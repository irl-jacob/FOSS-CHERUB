"""FOSS-CHERUB v1.0.0 — 4-view local PR & commit-range reviewer TUI."""
from __future__ import annotations

import json
from pathlib import Path
from typing import List, Optional

from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import ContentSwitcher, DataTable, Label, OptionList, Static
from textual.widgets.option_list import Option

from app.services.correction_service import CorrectionService
from app.services.export_service import to_sarif
from app.tui.range_data import (
    FindingViewModel,
    RangeReviewBundle,
    SEVERITY_RANK,
    VERSION,
    default_range_refs,
    load_range_bundle,
    severity_counts,
)
from app.tui.range_widgets import (
    AMBER,
    CYAN,
    ConfirmOverwriteModal,
    EMERALD,
    FindingDetailModal,
    LogsModal,
    MUTED,
    RED,
    RangeSettingsModal,
    render_unified_diff,
    render_yaml_preview,
    severity_badge_text,
    severity_color,
)

FILTER_MODES = ("all", "high+", "medium+", "findings_only")
FILTER_LABELS = {
    "all": "All files",
    "high+": "CRITICAL/HIGH",
    "medium+": "MEDIUM+",
    "findings_only": "With findings",
}
VIEW_ORDER = ("review", "dashboard", "fallback")

FOOTER_TEXT = {
    "review": "[j/k] Navigate  [Enter] Inspect  [d] Toggle Diff  [f] Filter  [e] Export SARIF  [Tab] View  [q] Quit",
    "dashboard": "[Tab] Switch View  [r] Re-run Scan  [i] Toggle Inference  [s] Settings  [↓/↑] Navigate  [Enter] Inspect  [q] Quit",
    "fallback": "[w] Write Workflow File  [r] Retry Inference  [v] View Logs  [Tab] Switch View  [q] Quit",
}


class RangeReviewApp(App):
    """Minimal rounded-border commit-range PR reviewer with deterministic fallback."""

    TITLE = f"FOSS-CHERUB v{VERSION}"
    CSS_PATH = "range.tcss"
    BINDINGS = [
        Binding("tab", "next_view", "Switch View", priority=True),
        Binding("j", "nav_down", "Down", show=False),
        Binding("k", "nav_up", "Up", show=False),
        Binding("down", "nav_down", "Down", show=False),
        Binding("up", "nav_up", "Up", show=False),
        Binding("enter", "inspect_selected", "Inspect", show=False),
        Binding("d", "toggle_diff", "Toggle Diff", show=False),
        Binding("f", "cycle_filter", "Filter", show=False),
        Binding("e", "export_sarif", "Export SARIF", show=False),
        Binding("r", "rerun_scan", "Re-run", show=False),
        Binding("i", "toggle_inference", "Toggle Inference", show=False),
        Binding("s", "open_settings", "Settings", show=False),
        Binding("w", "write_workflow", "Write Workflow", show=False),
        Binding("v", "view_logs", "View Logs", show=False),
        Binding("escape", "handle_escape", "Back", show=False),
        Binding("q", "quit", "Quit", show=False),
    ]

    def __init__(
        self,
        repo_path: str = ".",
        *,
        base: Optional[str] = None,
        head: Optional[str] = None,
        enable_inference: bool = False,
        initial_view: Optional[str] = None,
        bundle: Optional[RangeReviewBundle] = None,
        **kwargs,
    ):
        super().__init__(**kwargs)
        self.repo_path = str(Path(repo_path).resolve())
        if base and head:
            self.base_ref, self.head_ref = base, head
        else:
            def_base, def_head = default_range_refs(self.repo_path)
            self.base_ref = base or def_base
            self.head_ref = head or def_head
        self.enable_inference = enable_inference
        self.initial_view = initial_view
        self.bundle: Optional[RangeReviewBundle] = bundle
        self.active_view = "review"
        self.filter_idx = 0
        self.diff_expanded = False
        self.ignored_rules: set[str] = set()
        self.visible_files: List[str] = []
        self.selected_file: Optional[str] = None
        self.selected_finding: Optional[FindingViewModel] = None
        self._table_findings: List[FindingViewModel] = []

    def compose(self) -> ComposeResult:
        with Horizontal(id="rr-header"):
            yield Static(f"◈ FOSS-CHERUB v{VERSION}", id="rr-brand")
            yield Static(f"{self.base_ref}..{self.head_ref}", id="rr-range-badge", markup=False)
            yield Static("LOADING", id="rr-mode-pill")
        yield Static(
            "WARN: LLM Inference Disabled — Running Deterministic Static Scanners Only (Fallback Active)",
            id="rr-fallback-banner",
        )
        with ContentSwitcher(initial="review", id="rr-views"):
            # View 1: Primary 3-Pane PR Review View
            with Horizontal(id="view-review"):
                with Vertical(id="pr-files-pane", classes="rr-box") as files_box:
                    files_box.border_title = "Changed Files"
                    yield OptionList(id="pr-files-list")
                with Vertical(id="pr-right-col"):
                    with VerticalScroll(id="pr-diff-pane", classes="rr-box") as diff_box:
                        diff_box.border_title = "Code Diff"
                        yield Static("", id="pr-diff-view")
                    with Vertical(id="pr-finding-pane", classes="rr-box") as finding_box:
                        finding_box.border_title = "AI Review Finding"
                        with VerticalScroll(id="pr-finding-scroll"):
                            yield Label("Select a changed file to inspect findings.", id="pr-finding-title")
                            yield Static("", id="pr-finding-body", markup=False)
                            yield Static("", id="pr-finding-patch")
            # View 2: Commit-Range & Release Audit Summary Dashboard
            with Vertical(id="view-dashboard"):
                cfg_box = Static("Loading commit-range audit summary…", id="dash-config-box", classes="rr-box", markup=False)
                cfg_box.border_title = "Commit Range & Configuration"
                yield cfg_box
                metrics_box = Static("", id="dash-metrics-bar", classes="rr-box-emerald")
                metrics_box.border_title = "Audit Metrics"
                yield metrics_box
                with Vertical(id="dash-table-box", classes="rr-box") as tbl_box:
                    tbl_box.border_title = "Audit Findings (Sorted by Severity)"
                    yield DataTable(id="dash-table", cursor_type="row")
                with VerticalScroll(id="dash-preview-box", classes="rr-box") as prev_box:
                    prev_box.border_title = "Selected Finding Preview & Recommendation"
                    yield Static("Highlight a finding row to inspect details.", id="dash-preview-text", markup=False)
            # View 4: Inference-Disabled Fallback & GitHub Action Export View
            with Horizontal(id="view-fallback"):
                with Vertical(id="fb-left-pane", classes="rr-box-amber") as fb_left:
                    fb_left.border_title = "Static Scanner Suite"
                    with VerticalScroll(id="fb-scanners"):
                        yield Static("Loading scanner suite status…", id="fb-scanner-list")
                    yield Static("", id="fb-summary", markup=False)
                with Vertical(id="fb-right-pane", classes="rr-box") as fb_right:
                    fb_right.border_title = "GitHub Action Workflow Preview (.github/workflows/foss-cherub.yml)"
                    with VerticalScroll(id="fb-workflow-scroll"):
                        yield Static("", id="fb-workflow-view")
        yield Static(FOOTER_TEXT["review"], id="rr-footer", markup=False)

    def on_mount(self) -> None:
        table = self.query_one("#dash-table", DataTable)
        table.add_columns("Severity", "File & Location", "Rule ID", "Source", "Description")
        if self.bundle is not None:
            self._apply_bundle(self.bundle, route_initial=True)
        else:
            self._set_view(self.initial_view or "review")
            self._run_review_worker()

    @work(thread=True, group="range-review", exclusive=True)
    def _run_review_worker(self) -> None:
        try:
            bundle = load_range_bundle(
                self.repo_path,
                self.base_ref,
                self.head_ref,
                enable_inference=self.enable_inference,
                ignored_rules=set(self.ignored_rules),
            )
            self.call_from_thread(self._apply_bundle, bundle, self.initial_view is None and self.bundle is None)
        except Exception as exc:
            self.call_from_thread(self._handle_load_error, str(exc))

    def _handle_load_error(self, message: str) -> None:
        self.query_one("#rr-mode-pill", Static).update("ERROR")
        self.notify(f"Commit-range review failed: {message}", severity="error", timeout=10)
        self._set_view("fallback")

    def _apply_bundle(self, bundle: RangeReviewBundle, route_initial: bool = False) -> None:
        self.bundle = bundle
        self._update_chrome()
        self._render_files_list()
        self._render_dashboard()
        self._render_fallback()
        if route_initial:
            if self.initial_view in VIEW_ORDER:
                self._set_view(self.initial_view)
            elif bundle.fallback_active and not self.enable_inference:
                self._set_view("fallback")
            elif bundle.fallback_active:
                self._set_view("fallback")
            else:
                self._set_view("review")
        else:
            self._set_view(self.active_view)

    def _update_chrome(self) -> None:
        b = self.bundle
        if b is None:
            return
        base_short = b.result.base_sha[:7]
        head_short = b.result.head_sha[:7]
        self.query_one("#rr-range-badge", Static).update(
            f"  {b.base_ref} ({base_short}) → {b.head_ref} ({head_short})  │  {Path(b.repo_path).name}"
        )
        pill = self.query_one("#rr-mode-pill", Static)
        banner = self.query_one("#rr-fallback-banner", Static)
        if b.fallback_active:
            pill.update("FALLBACK · STATIC ONLY")
            pill.set_class(True, "fallback")
            banner.display = True
        else:
            pill.update(f"LLM · {b.inference_provider.upper()}")
            pill.set_class(False, "fallback")
            banner.display = False

    def _set_view(self, view_name: str) -> None:
        if view_name not in VIEW_ORDER:
            return
        self.active_view = view_name
        self.query_one("#rr-views", ContentSwitcher).current = f"view-{view_name}"
        self.query_one("#rr-footer", Static).update(FOOTER_TEXT[view_name])
        if view_name == "review":
            self.query_one("#pr-files-list", OptionList).focus()
        elif view_name == "dashboard":
            self.query_one("#dash-table", DataTable).focus()

    def _render_files_list(self) -> None:
        b = self.bundle
        if b is None:
            return
        mode = FILTER_MODES[self.filter_idx]
        ol = self.query_one("#pr-files-list", OptionList)
        ol.clear_options()
        files_box = self.query_one("#pr-files-pane", Vertical)
        files_box.border_title = f"Changed Files ({FILTER_LABELS[mode]})"

        self.visible_files = []
        for change in b.result.changes:
            path = str(change.get("path", ""))
            sev = b.file_severities.get(path, "OK")
            if mode == "high+" and sev not in ("CRITICAL", "HIGH"):
                continue
            if mode == "medium+" and sev not in ("CRITICAL", "HIGH", "MEDIUM"):
                continue
            if mode == "findings_only" and sev == "OK":
                continue
            self.visible_files.append(path)
            badge = severity_badge_text(sev)
            color = severity_color(sev)
            line = Text()
            line.append(f"{badge:<10}", style=f"bold {color}")
            line.append(f" {path}", style="#e2e8f0")
            ol.add_option(Option(line, id=path))

        if not self.visible_files:
            ol.add_option(Option(Text("No changed files match filter", style=MUTED), disabled=True))
            self.selected_file = None
            self.selected_finding = None
            self._update_review_right_panes(None)
            return

        ol.highlighted = 0
        self.selected_file = self.visible_files[0]
        self._update_review_right_panes(self.selected_file)

    def _update_review_right_panes(self, path: Optional[str]) -> None:
        b = self.bundle
        diff_view = self.query_one("#pr-diff-view", Static)
        f_title = self.query_one("#pr-finding-title", Label)
        f_body = self.query_one("#pr-finding-body", Static)
        f_patch = self.query_one("#pr-finding-patch", Static)
        if b is None or not path:
            diff_view.update(Text("No commit-range diff loaded.", style=MUTED))
            f_title.update("No findings to display.")
            f_body.update("")
            f_patch.update("")
            self.selected_finding = None
            return

        file_findings = [vm for vm in b.findings if vm.finding.path == path]
        flagged = {vm.finding.line for vm in file_findings}
        remedies = {vm.finding.line: vm.after_line for vm in file_findings}
        patch_text = b.file_patches.get(path, "")
        self.query_one("#pr-diff-pane", VerticalScroll).border_title = f"Code Diff — {path}"
        diff_view.update(render_unified_diff(patch_text, flagged_lines=flagged, remediation_map=remedies))

        if not file_findings:
            self.selected_finding = None
            f_title.update(f"[OK] {path} — no findings on changed lines")
            f_body.update("Deterministic checks found no issues on modified lines in this file.")
            f_patch.update("")
            return

        vm = file_findings[0]
        self.selected_finding = vm
        badge = severity_badge_text(vm.severity)
        extra = f"  (+{len(file_findings) - 1} more in file — press Enter or Tab)" if len(file_findings) > 1 else ""
        f_title.update(f"{badge} {vm.rule_id} · {vm.title}{extra}")
        f_body.update(
            f"Source: {vm.source_tag} ({vm.confidence_label})  │  Line {vm.finding.line}\n"
            f"{vm.explanation}"
        )
        patch_preview = Text()
        patch_preview.append(f"- {vm.before_line}\n", style=RED)
        patch_preview.append(f"+ {vm.after_line}", style=EMERALD)
        f_patch.update(patch_preview)

    def _render_dashboard(self) -> None:
        b = self.bundle
        if b is None:
            return
        inf_text = (
            f"Active ({b.inference_provider} · {b.inference_model})"
            if not b.fallback_active
            else f"Disabled / Fallback Active ({b.inference_provider})"
        )
        self.query_one("#dash-config-box", Static).update(
            f"Base:   {b.base_ref} ({b.result.base_sha[:12]})     "
            f"Head: {b.head_ref} ({b.result.head_sha[:12]})\n"
            f"Stats:  {b.commit_count} commit(s)  │  {len(b.result.changes)} file(s) changed  "
            f"(+{b.lines_added} -{b.lines_removed})  │  Inference: {inf_text}"
        )
        counts = severity_counts(b)
        overall = "ACTION REQUIRED" if (counts["CRITICAL"] or counts["HIGH"]) else ("REVIEW" if counts["MEDIUM"] else "PASS")
        overall_color = RED if overall == "ACTION REQUIRED" else (AMBER if overall == "REVIEW" else EMERALD)
        metrics = Text()
        metrics.append(f"Files Scanned: {len(b.result.coverage.scanned)}", style=CYAN)
        metrics.append("  │  ")
        metrics.append(f"Critical: {counts['CRITICAL']}", style=RED if counts["CRITICAL"] else MUTED)
        metrics.append("  │  ")
        metrics.append(f"High: {counts['HIGH']}", style=RED if counts["HIGH"] else MUTED)
        metrics.append("  │  ")
        metrics.append(f"Medium: {counts['MEDIUM']}", style=AMBER if counts["MEDIUM"] else MUTED)
        metrics.append("  │  ")
        metrics.append(f"Low: {counts['LOW']}", style=CYAN if counts["LOW"] else MUTED)
        metrics.append("  │  ")
        metrics.append(f"Overall: {overall}", style=f"bold {overall_color}")
        self.query_one("#dash-metrics-bar", Static).update(metrics)

        table = self.query_one("#dash-table", DataTable)
        table.clear()
        self._table_findings = sorted(
            b.findings,
            key=lambda vm: (SEVERITY_RANK.get(vm.severity, 4), vm.finding.path, vm.finding.line),
        )
        for idx, vm in enumerate(self._table_findings):
            sev_txt = Text(severity_badge_text(vm.severity), style=f"bold {severity_color(vm.severity)}")
            table.add_row(
                sev_txt,
                f"{vm.finding.path}:{vm.finding.line}",
                vm.rule_id,
                vm.source_tag,
                vm.title,
                key=str(idx),
            )
        if self._table_findings:
            self.selected_finding = self._table_findings[0]
            self._update_dashboard_preview(self._table_findings[0])
        else:
            self.query_one("#dash-preview-text", Static).update(
                "No findings on changed lines in this commit range."
            )

    def _update_dashboard_preview(self, vm: FindingViewModel) -> None:
        self.query_one("#dash-preview-text", Static).update(
            f"{severity_badge_text(vm.severity)} {vm.rule_id} at {vm.finding.path}:{vm.finding.line} "
            f"[{vm.source_tag} · {vm.confidence_label}]\n"
            f"Why it matters: {vm.explanation}\n"
            f"Suggested fix:  {vm.after_line}"
        )

    def _render_fallback(self) -> None:
        b = self.bundle
        if b is None:
            return
        lines = Text()
        for st in b.scanners:
            if st.status == "PASS":
                tag, col = "[PASS]", EMERALD
            elif st.status == "WARN":
                tag, col = "[WARN]", AMBER
            elif st.status == "FAIL":
                tag, col = "[FAIL]", RED
            else:
                tag, col = "[SKIP]", MUTED
            lines.append(f"{tag:<7}", style=f"bold {col}")
            lines.append(f" {st.name:<24}", style="bold #e2e8f0")
            lines.append(f" findings={st.findings_count:<3}", style=CYAN)
            if st.duration_ms > 0:
                lines.append(f" {st.duration_ms:>6.1f}ms", style=MUTED)
            lines.append(f"\n        {st.detail}\n", style=MUTED)
        self.query_one("#fb-scanner-list", Static).update(lines)

        counts = severity_counts(b)
        self.query_one("#fb-summary", Static).update(
            f"Summary: {len(b.result.coverage.scanned)} scanned · {len(b.result.coverage.skipped)} skipped · "
            f"{len(b.findings)} finding(s) ({counts['CRITICAL']}C/{counts['HIGH']}H/{counts['MEDIUM']}M/{counts['LOW']}L)\n"
            f"Duration: {b.duration_ms:.1f} ms  │  Fallback mode: {'ACTIVE' if b.fallback_active else 'OFF'}"
        )
        self.query_one("#fb-workflow-view", Static).update(render_yaml_preview(b.workflow_yaml))

    # --- Event handlers ---
    def on_option_list_option_highlighted(self, event: OptionList.OptionHighlighted) -> None:
        if event.option_list.id == "pr-files-list" and event.option.id:
            self.selected_file = str(event.option.id)
            self._update_review_right_panes(self.selected_file)

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_list.id == "pr-files-list" and event.option.id:
            self.selected_file = str(event.option.id)
            self._update_review_right_panes(self.selected_file)
            self.action_inspect_selected()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id != "dash-table" or event.row_key is None:
            return
        try:
            idx = int(str(event.row_key.value))
            if 0 <= idx < len(self._table_findings):
                self.selected_finding = self._table_findings[idx]
                self._update_dashboard_preview(self.selected_finding)
        except ValueError:
            pass

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "dash-table":
            self.action_inspect_selected()

    # --- Navigation & Actions ---
    def action_next_view(self) -> None:
        idx = VIEW_ORDER.index(self.active_view) if self.active_view in VIEW_ORDER else 0
        self._set_view(VIEW_ORDER[(idx + 1) % len(VIEW_ORDER)])

    def action_nav_down(self) -> None:
        if self.active_view == "review":
            ol = self.query_one("#pr-files-list", OptionList)
            if ol.option_count > 0:
                ol.action_cursor_down()
        elif self.active_view == "dashboard":
            table = self.query_one("#dash-table", DataTable)
            if table.row_count > 0:
                table.move_cursor(row=min(table.row_count - 1, table.cursor_row + 1))

    def action_nav_up(self) -> None:
        if self.active_view == "review":
            ol = self.query_one("#pr-files-list", OptionList)
            if ol.option_count > 0:
                ol.action_cursor_up()
        elif self.active_view == "dashboard":
            table = self.query_one("#dash-table", DataTable)
            if table.row_count > 0:
                table.move_cursor(row=max(0, table.cursor_row - 1))

    def action_toggle_diff(self) -> None:
        if self.active_view != "review":
            return
        self.diff_expanded = not self.diff_expanded
        self.query_one("#pr-finding-pane", Vertical).display = not self.diff_expanded

    def action_cycle_filter(self) -> None:
        if self.active_view != "review":
            return
        self.filter_idx = (self.filter_idx + 1) % len(FILTER_MODES)
        self._render_files_list()

    def action_inspect_selected(self) -> None:
        if self.selected_finding is None:
            self.notify("No finding selected to inspect.", severity="information")
            return
        vm = self.selected_finding
        self.push_screen(FindingDetailModal(vm), lambda action: self._on_modal_action(vm, action))

    def _on_modal_action(self, vm: FindingViewModel, action: Optional[str]) -> None:
        if action == "copy":
            self.copy_to_clipboard(vm.patch_diff)
            self.notify("Copied unified patch diff to clipboard.")
        elif action == "ignore":
            self.ignored_rules.add(vm.rule_id)
            self.notify(f"Ignored rule {vm.rule_id} for this session.")
            if self.bundle is not None:
                self._run_review_worker()
        elif action == "apply":
            self._apply_patch_safely(vm)

    def _apply_patch_safely(self, vm: FindingViewModel) -> None:
        if vm.after_line.lstrip().startswith("#"):
            self.notify("No automated replacement for this rule — review manually.", severity="warning")
            return
        try:
            svc = CorrectionService(self.repo_path)
            preview = svc.preview(vm.finding.path, vm.before_line, vm.after_line)
            svc.apply(preview)
            self.notify(f"Applied suggested patch to {vm.finding.path}:{vm.finding.line}. Re-run tests & scan.")
        except (OSError, UnicodeError, ValueError) as exc:
            self.notify(f"Could not apply patch automatically: {exc}", severity="error")

    def action_export_sarif(self) -> None:
        if self.bundle is None:
            self.notify("No review loaded yet.", severity="warning")
            return
        target = Path(self.repo_path) / "foss-cherub.sarif"
        if target.exists():
            self.push_screen(
                ConfirmOverwriteModal(str(target), label="SARIF report"),
                lambda ok: self._write_sarif(target) if ok else self.notify("SARIF export cancelled."),
            )
        else:
            self._write_sarif(target)

    def _write_sarif(self, target: Path) -> None:
        assert self.bundle is not None
        try:
            payload = to_sarif(self.bundle.result)
            target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            self.notify(f"Exported SARIF report to {target}")
        except OSError as exc:
            self.notify(f"Failed to export SARIF: {exc}", severity="error")

    def action_write_workflow(self) -> None:
        if self.bundle is None:
            return
        target = Path(self.repo_path) / ".github" / "workflows" / "foss-cherub.yml"
        if target.exists():
            self.push_screen(
                ConfirmOverwriteModal(str(target), label="GitHub Action workflow"),
                lambda ok: self._do_write_workflow(target) if ok else self.notify("Workflow write cancelled."),
            )
        else:
            self._do_write_workflow(target)

    def _do_write_workflow(self, target: Path) -> None:
        assert self.bundle is not None
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(self.bundle.workflow_yaml, encoding="utf-8")
            self.notify(f"Wrote workflow file to {target}")
        except OSError as exc:
            self.notify(f"Failed to write workflow: {exc}", severity="error")

    def action_rerun_scan(self) -> None:
        self.notify("Re-running commit-range review…")
        self._run_review_worker()

    def action_toggle_inference(self) -> None:
        self.enable_inference = not self.enable_inference
        label = "enabled" if self.enable_inference else "disabled (fallback active)"
        self.notify(f"Inference {label}. Re-running review…")
        self._run_review_worker()

    def action_open_settings(self) -> None:
        self.push_screen(
            RangeSettingsModal(self.enable_inference, self.base_ref, self.head_ref),
            lambda act: self.action_toggle_inference() if act == "toggle_inference" else None,
        )

    def action_view_logs(self) -> None:
        logs = self.bundle.logs if self.bundle else ["No logs yet."]
        self.push_screen(LogsModal(logs))

    def action_handle_escape(self) -> None:
        if self.diff_expanded:
            self.diff_expanded = False
            self.query_one("#pr-finding-pane", Vertical).display = True
        elif self.active_view != "review":
            self._set_view("review")


def main(
    repo_path: str = ".",
    *,
    base: Optional[str] = None,
    head: Optional[str] = None,
    enable_inference: bool = False,
    initial_view: Optional[str] = None,
) -> None:
    RangeReviewApp(
        repo_path=repo_path,
        base=base,
        head=head,
        enable_inference=enable_inference,
        initial_view=initial_view,
    ).run()


__all__ = ["FOOTER_TEXT", "FILTER_MODES", "RangeReviewApp", "VIEW_ORDER", "main"]
