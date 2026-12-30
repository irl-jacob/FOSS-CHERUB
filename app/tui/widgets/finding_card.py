"""Plain-English Finding Detail Card with Before/After fix and collapsed technical details."""

from __future__ import annotations

import json
from typing import Any, Dict, Optional

from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Collapsible, Label, Markdown, Static

from app.services.advisory_lookup import CWEInfo
from app.services.verification_service import VERDICT_LABELS


class FindingCard(Vertical):
    """Displays one finding in jargon-free language with optional MITRE/NVD references."""

    def compose(self) -> ComposeResult:
        yield Label("Select an issue to see a plain-English explanation.", id="fc-header", classes="fc-header")
        yield Static("", id="fc-summary", classes="fc-summary", markup=False)
        yield Label("Why not to use this code", classes="fc-section-title")
        yield Static("", id="fc-why-not", classes="fc-body", markup=False)
        with Horizontal(id="fc-diff-row"):
            with Vertical(id="fc-before-box", classes="fc-code-box"):
                yield Label("Current code (risky)", classes="fc-code-label")
                yield Static("", id="fc-before", markup=False)
            with Vertical(id="fc-after-box", classes="fc-code-box"):
                yield Label("Suggested fix (safer)", classes="fc-code-label")
                yield Static("", id="fc-after", markup=False)
        yield Static("", id="fc-steps", classes="fc-body", markup=False)
        yield Label("Why this fix works", classes="fc-section-title")
        yield Static("", id="fc-why-fix", classes="fc-body", markup=False)
        yield Label("Official reference IDs", classes="fc-section-title")
        yield Static("", id="fc-refs", classes="fc-body", markup=False)
        with Horizontal(classes="actions"):
            yield Button("Check with AI", id="fc-verify", variant="primary")
            yield Button("Preview & Apply Fix", id="fc-fix")
        with Collapsible(title="Technical details (raw data, line citations)", collapsed=True, id="fc-tech"):
            yield Markdown("No finding selected.", id="fc-tech-md")

    def show_finding(
        self,
        finding: Dict[str, Any],
        *,
        cwe_info: Optional[CWEInfo] = None,
    ) -> None:
        ai = finding.get("ai_review") if isinstance(finding.get("ai_review"), dict) else None
        sev = str(finding.get("severity") or "MEDIUM").upper()
        sym = {"CRITICAL": "[!]", "HIGH": "[▲]", "MEDIUM": "[•]", "LOW": "[i]"}.get(sev, "[•]")
        file_path = finding.get("file_path", "")
        line_no = finding.get("line_number", "?")

        if ai:
            verdict_badge = VERDICT_LABELS.get(ai.get("ai_verdict", ""), "[?] Needs a human look")
            summary = ai.get("one_line_summary") or (cwe_info.one_line_summary if cwe_info else "")
            why_not = ai.get("why_not_to_use") or (cwe_info.why_not_to_use if cwe_info else "")
            fix_code = ai.get("suggested_fix_code") or (cwe_info.safe_pattern if cwe_info else "No automated snippet proposed.")
            steps = ai.get("suggested_fix_steps") or []
            why_fix = ai.get("why_fix_works") or (cwe_info.safe_pattern if cwe_info else "Review the change before applying.")
        else:
            verdict_badge = "[•] Waiting for AI check (rule alert shown)"
            summary = cwe_info.one_line_summary if cwe_info else (finding.get("vulnerability") or "Potential security issue.")
            why_not = cwe_info.why_not_to_use if cwe_info else "Click 'Check with AI' for a plain-English explanation tailored to your code."
            fix_code = cwe_info.safe_pattern if cwe_info else "Run 'Check with AI' to generate a suggested fix."
            steps = ["Click 'Check with AI' to review this code in context.", "Preview any change before saving."]
            why_fix = "Once checked with AI, this section explains how the suggested change closes the risk."

        title = cwe_info.plain_title if cwe_info else (finding.get("cwe_id") or "Security issue")
        self.query_one("#fc-header", Label).update(f"{sym} {sev} · {verdict_badge}")
        self.query_one("#fc-summary", Static).update(f"{file_path}, line {line_no} — {title}\n{summary}")
        self.query_one("#fc-why-not", Static).update(why_not)
        self.query_one("#fc-before", Static).update(finding.get("code_snippet") or "(source unavailable)")
        self.query_one("#fc-after", Static).update(fix_code)
        steps_text = "Steps: " + "  ".join(f"{i}) {s}" for i, s in enumerate(steps, start=1)) if steps else ""
        self.query_one("#fc-steps", Static).update(steps_text)
        self.query_one("#fc-why-fix", Static).update(why_fix)

        ref_lines = []
        if cwe_info:
            src_label = "MITRE CWE API" if cwe_info.source == "mitre_cwe_api" else "Offline CWE reference"
            ref_lines.append(f"• Type of mistake: {cwe_info.cwe_id} ({cwe_info.name}) — {src_label}")
            if cwe_info.example_cves:
                ref_lines.append("• Similar real-world examples (NOT a claim about your code):")
                for ex in cwe_info.example_cves:
                    ref_lines.append(f"  - {ex.cve_id}: {ex.description[:120]}")
            else:
                ref_lines.append("• Similar real-world examples: None cached offline.")
        else:
            ref_lines.append(f"• Type of mistake: {finding.get('cwe_id') or 'Not classified'}")
        ref_lines.append("• Dependencies affected: None (custom source finding, not a library CVE)")
        self.query_one("#fc-refs", Static).update("\n".join(ref_lines))

        tech_payload = {"scanner_finding": finding}
        self.query_one("#fc-tech-md", Markdown).update(
            "```json\n" + json.dumps(tech_payload, indent=2, default=str) + "\n```"
        )


__all__ = ["FindingCard"]
