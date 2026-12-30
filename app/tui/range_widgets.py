"""Reusable widgets and modals for the FOSS-CHERUB v1.0.0 commit-range TUI."""
from __future__ import annotations

from typing import List, Optional

from rich.syntax import Syntax
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Label, Static

from app.tui.range_data import FindingViewModel
from crag.provider_config import ConfigService

CYAN = "#22d3ee"
EMERALD = "#10b981"
AMBER = "#f59e0b"
RED = "#ef4444"
MUTED = "#94a3b8"


def severity_color(severity: str) -> str:
    sev = severity.upper()
    if sev in ("CRITICAL", "HIGH"):
        return RED
    if sev == "MEDIUM":
        return AMBER
    if sev == "LOW":
        return CYAN
    return EMERALD


def severity_badge_text(severity: str) -> str:
    sev = severity.upper()
    if sev == "CRITICAL":
        return "[CRITICAL]"
    if sev == "HIGH":
        return "[HIGH]"
    if sev == "MEDIUM":
        return "[MED]"
    if sev == "LOW":
        return "[LOW]"
    return "[OK]"


def render_unified_diff(
    patch_text: str,
    *,
    flagged_lines: Optional[set[int]] = None,
    remediation_map: Optional[dict[int, str]] = None,
) -> Text:
    """Render unified diff with line numbers, red flagged lines, and green remediations."""
    flagged = flagged_lines or set()
    remedies = remediation_map or {}
    out = Text(no_wrap=False)
    if not patch_text.strip():
        out.append("No unified diff lines for this file in the selected commit range.", style=MUTED)
        return out

    new_line = 0
    old_line = 0
    import re

    hunk_re = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")
    for raw in patch_text.splitlines():
        if raw.startswith("@@"):
            m = hunk_re.match(raw)
            if m:
                old_line = int(m.group(1))
                new_line = int(m.group(2))
            out.append(f"{raw}\n", style=f"bold {CYAN}")
        elif raw.startswith(("---", "+++", "diff --git", "index ", "rename ")):
            out.append(f"{raw}\n", style=MUTED)
        elif raw.startswith("+"):
            is_flagged = new_line in flagged
            gutter = f"   {new_line:>4} │ "
            if is_flagged:
                out.append(gutter, style=f"bold {RED}")
                out.append(f"{raw}  ◀ FLAGGED\n", style=f"bold {RED} on #2a0d12")
                if new_line in remedies:
                    out.append(f"    fix │ +{remedies[new_line]}\n", style=f"{EMERALD} on #052e22")
            else:
                out.append(gutter, style=EMERALD)
                out.append(f"{raw}\n", style=EMERALD)
            new_line += 1
        elif raw.startswith("-"):
            gutter = f"{old_line:>4}    │ "
            out.append(gutter, style=RED)
            out.append(f"{raw}\n", style=RED)
            old_line += 1
        else:
            gutter = f"{old_line:>4} {new_line:>3}│ "
            out.append(gutter, style=MUTED)
            out.append(f"{raw}\n", style="#cbd5e1")
            old_line += 1
            new_line += 1
    return out


class FindingDetailModal(ModalScreen[Optional[str]]):
    """View 3: Fullscreen centered Finding Detail & Patch Remediation Modal."""

    BINDINGS = [
        Binding("escape", "dismiss_modal", "Back"),
        Binding("y", "apply_patch", "Apply Patch"),
        Binding("c", "copy_diff", "Copy Diff"),
        Binding("n", "ignore_rule", "Ignore Rule"),
    ]

    def __init__(self, vm: FindingViewModel):
        super().__init__()
        self.vm = vm

    def compose(self) -> ComposeResult:
        vm = self.vm
        color = severity_color(vm.severity)
        chips = Text()
        chips.append(f" {severity_badge_text(vm.severity)} ", style=f"bold #0b1120 on {color}")
        chips.append("  ")
        chips.append(f"Rule: {vm.rule_id}", style=f"bold {CYAN}")
        chips.append("  │  ")
        chips.append(f"File: {vm.finding.path}:{vm.finding.line}", style="#e2e8f0")
        chips.append("  │  ")
        chips.append(f"Engine: {vm.engine_name}", style="#cbd5e1")
        chips.append("  │  ")
        chips.append(f"Confidence: {vm.confidence_label}", style=AMBER if vm.source_tag == "LLM" else EMERALD)

        before_txt = Text()
        before_txt.append(f"- {vm.before_line}", style=RED)

        after_txt = Text()
        after_txt.append(f"+ {vm.after_line}", style=EMERALD)

        checklist_txt = Text()
        for done, label in vm.checklist:
            mark = "[x]" if done else "[ ]"
            style = EMERALD if done else "#e2e8f0"
            checklist_txt.append(f"{mark} {label}\n", style=style)

        with Vertical(id="fd-dialog"):
            yield Label(f"Finding Detail — {vm.title}", id="fd-title")
            yield Static(chips, id="fd-chips")
            with Horizontal(id="fd-diff-row"):
                with Vertical(id="fd-before-box", classes="fd-diff-box") as before_box:
                    before_box.border_title = "Before (Vulnerable)"
                    yield Static(before_txt)
                with Vertical(id="fd-after-box", classes="fd-diff-box") as after_box:
                    after_box.border_title = "After (Suggested Remediation)"
                    yield Static(after_txt)
            yield Static(f"Root cause: {vm.explanation}", id="fd-explanation", markup=False)
            check_widget = Static(checklist_txt, id="fd-checklist")
            check_widget.border_title = "Remediation Checklist"
            yield check_widget
            yield Static(
                "[y] Apply Patch   [c] Copy Diff   [n] Ignore Rule   [Esc] Back",
                id="fd-actions",
            )

    def action_dismiss_modal(self) -> None:
        self.dismiss(None)

    def action_apply_patch(self) -> None:
        self.dismiss("apply")

    def action_copy_diff(self) -> None:
        self.dismiss("copy")

    def action_ignore_rule(self) -> None:
        self.dismiss("ignore")


class ConfirmOverwriteModal(ModalScreen[bool]):
    """Safe overwrite confirmation dialog before writing SARIF or workflow YAML."""

    BINDINGS = [
        Binding("escape", "cancel", "Cancel"),
        Binding("y", "confirm", "Overwrite"),
        Binding("n", "cancel", "Cancel"),
    ]

    def __init__(self, target_path: str, label: str = "file"):
        super().__init__()
        self.target_path = target_path
        self.label = label

    def compose(self) -> ComposeResult:
        with Vertical(id="confirm-dialog", classes="rr-modal-dialog"):
            yield Label(f"Confirm overwrite — {self.label}", classes="rr-modal-title")
            yield Static(
                f"The target {self.label} already exists:\n{self.target_path}\n\nOverwrite it?",
                markup=False,
            )
            with Horizontal(classes="rr-modal-actions"):
                yield Button("Cancel [n/Esc]", id="confirm-no")
                yield Button("Overwrite [y]", id="confirm-yes", variant="warning")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "confirm-yes")

    def action_confirm(self) -> None:
        self.dismiss(True)

    def action_cancel(self) -> None:
        self.dismiss(False)


class LogsModal(ModalScreen[None]):
    """Diagnostics log viewer opened with [v] in the fallback/export view."""

    BINDINGS = [
        Binding("escape", "close", "Close"),
        Binding("q", "close", "Close"),
    ]

    def __init__(self, logs: List[str]):
        super().__init__()
        self.logs = logs

    def compose(self) -> ComposeResult:
        with Vertical(classes="rr-modal-dialog"):
            yield Label("Review & Fallback Logs", classes="rr-modal-title")
            with VerticalScroll(id="logs-body"):
                yield Static("\n".join(self.logs) or "No log entries recorded.", markup=False)
            with Horizontal(classes="rr-modal-actions"):
                yield Button("Close [Esc]", id="logs-close", variant="primary")

    def on_button_pressed(self, _event: Button.Pressed) -> None:
        self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)


class RangeSettingsModal(ModalScreen[Optional[str]]):
    """Lightweight read-only configuration & fallback toggle modal opened with [s]."""

    BINDINGS = [
        Binding("escape", "close", "Close"),
        Binding("i", "toggle_inference", "Toggle Inference"),
    ]

    def __init__(self, inference_enabled: bool, base_ref: str, head_ref: str):
        super().__init__()
        self.inference_enabled = inference_enabled
        self.base_ref = base_ref
        self.head_ref = head_ref

    def compose(self) -> ComposeResult:
        cfg = ConfigService().load()
        info = (
            f"Commit range:   {self.base_ref}..{self.head_ref}\n"
            f"Inference mode: {'Enabled (opt-in)' if self.inference_enabled else 'Disabled (fallback active)'}\n"
            f"Chat provider:  {cfg.get('chat_provider', 'none')}\n"
            f"Chat model:     {cfg.get('chat_model') or '(provider default)'}\n"
            f"External APIs:  {'Allowed' if cfg.get('external_provider_enabled') else 'Blocked (local only)'}\n"
            f"SARIF default:  foss-cherub.sarif\n"
            f"Action path:    .github/workflows/foss-cherub.yml"
        )
        with Vertical(classes="rr-modal-dialog"):
            yield Label("FOSS-CHERUB v1.0.0 Settings", classes="rr-modal-title")
            yield Static(info, markup=False)
            with Horizontal(classes="rr-modal-actions"):
                yield Button("Toggle Inference [i]", id="rs-toggle")
                yield Button("Close [Esc]", id="rs-close", variant="primary")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "rs-toggle":
            self.dismiss("toggle_inference")
        else:
            self.dismiss(None)

    def action_toggle_inference(self) -> None:
        self.dismiss("toggle_inference")

    def action_close(self) -> None:
        self.dismiss(None)


def render_yaml_preview(yaml_text: str) -> Syntax:
    return Syntax(yaml_text, "yaml", theme="monokai", line_numbers=True, word_wrap=False, background_color="#0b1120")


__all__ = [
    "AMBER",
    "CYAN",
    "ConfirmOverwriteModal",
    "EMERALD",
    "FindingDetailModal",
    "LogsModal",
    "MUTED",
    "RED",
    "RangeSettingsModal",
    "render_unified_diff",
    "render_yaml_preview",
    "severity_badge_text",
    "severity_color",
]
