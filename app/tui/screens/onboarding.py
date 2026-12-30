"""5-step beginner-friendly first-run setup wizard ModalScreen."""

from __future__ import annotations

from typing import Any, Dict, Optional

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    Checkbox,
    ContentSwitcher,
    Input,
    Label,
    LoadingIndicator,
    RadioButton,
    RadioSet,
    Select,
    Static,
)

from crag.llm.providers import PROVIDER_PRESETS, probe_chat_connection
from crag.provider_config import ConfigService
from crag.secret_store import get_env_api_key, keyring_available, save_api_key

_PROVIDER_ORDER = ("gemini", "openai", "anthropic", "ollama", "none")


class OnboardingModal(ModalScreen[Optional[Dict[str, Any]]]):
    """Guided first-run setup modal for choosing Gemini / OpenAI / Anthropic / Ollama / Offline."""

    def __init__(self, config_service: Optional[ConfigService] = None):
        super().__init__()
        self.config_service = config_service or ConfigService()
        self.step = 1
        self.selected_provider = "gemini"
        self.entered_key = ""
        self.detected_env_var: Optional[str] = None
        self.selected_model = PROVIDER_PRESETS["gemini"]["default_model"]
        self.storage_choice = "keyring" if keyring_available() else "session"
        self.probe_ok = False
        self.probe_message = ""

    def compose(self) -> ComposeResult:
        with Vertical(id="onboarding-dialog"):
            yield Label("Welcome to FOSS-CHERUB", id="ob-title")
            yield Static("Step 1 of 5 · Setup takes under a minute", id="ob-step-label")
            with ContentSwitcher(initial="step-1", id="ob-steps"):
                with VerticalScroll(id="step-1"):
                    yield Static(
                        "FOSS-CHERUB checks your project for common security mistakes right on your computer.\n\n"
                        "• Scanning runs locally — your full project is never uploaded.\n"
                        "• Plain-English AI explanations are optional (Gemini, OpenAI, Anthropic, or local Ollama).\n"
                        "• Secrets like passwords and API keys are hidden before anything is sent to an AI.",
                        id="ob-welcome-text",
                    )
                with VerticalScroll(id="step-2"):
                    yield Label("Choose your AI helper:", classes="ob-label")
                    with RadioSet(id="ob-provider-radio"):
                        for idx, key in enumerate(_PROVIDER_ORDER):
                            preset = PROVIDER_PRESETS[key]
                            yield RadioButton(
                                f"{preset['label']} — {preset['description']}",
                                value=(idx == 0),
                                id=f"ob-prov-{key}",
                            )
                    yield Checkbox(
                        "I understand redacted code snippets around flagged lines will be sent to my chosen cloud AI.",
                        value=True,
                        id="ob-consent",
                    )
                with VerticalScroll(id="step-3"):
                    yield Static("", id="ob-key-info", markup=False)
                    yield Label("Model preset:", classes="ob-label")
                    yield Select(
                        [(label, mid) for label, mid in PROVIDER_PRESETS["gemini"]["models"]],
                        value=PROVIDER_PRESETS["gemini"]["default_model"],
                        allow_blank=False,
                        id="ob-model-select",
                    )
                    yield Label("API key (masked):", id="ob-key-label", classes="ob-label")
                    yield Input(placeholder="Paste your API key here", password=True, id="ob-api-key")
                    yield Label("Where to keep your key:", id="ob-storage-label", classes="ob-label")
                    has_kr = keyring_available()
                    with RadioSet(id="ob-storage-radio"):
                        yield RadioButton("OS password vault (recommended)", value=has_kr, id="ob-store-keyring", disabled=not has_kr)
                        yield RadioButton("This session only (memory)", value=not has_kr, id="ob-store-session")
                        yield RadioButton("Private user file (~/.config/foss-cherub, 0600)", value=False, id="ob-store-file")
                    yield Static("", id="ob-key-url", markup=False)
                with VerticalScroll(id="step-4"):
                    yield Static("Testing connection to your AI helper…", id="ob-probe-status", markup=False)
                    yield LoadingIndicator(id="ob-probe-spinner")
                    yield Button("Retry test", id="ob-retry")
                with VerticalScroll(id="step-5"):
                    yield Static("", id="ob-ready-summary", markup=False)
            with Horizontal(id="ob-actions"):
                yield Button("Skip (Offline only)", id="ob-skip")
                yield Button("← Back", id="ob-back", disabled=True)
                yield Button("Get started →", id="ob-next", variant="primary")

    def on_mount(self) -> None:
        self._update_step_ui()

    def _update_step_ui(self) -> None:
        self.query_one("#ob-steps", ContentSwitcher).current = f"step-{self.step}"
        self.query_one("#ob-step-label", Static).update(f"Step {self.step} of 5")
        self.query_one("#ob-back", Button).disabled = self.step == 1
        next_btn = self.query_one("#ob-next", Button)
        labels = {
            1: "Get started →",
            2: "Next →",
            3: "Test connection →",
            4: "Continue →",
            5: "Scan this folder now",
        }
        next_btn.label = labels[self.step]

        if self.step == 2:
            preset = PROVIDER_PRESETS[self.selected_provider]
            self.query_one("#ob-consent", Checkbox).display = bool(preset["external"])
        elif self.step == 3:
            self._prepare_step3()
        elif self.step == 4:
            self._run_probe()
        elif self.step == 5:
            preset = PROVIDER_PRESETS[self.selected_provider]
            mode_note = "Cloud (redacted snippets only)" if preset["external"] else "100% local / offline"
            self.query_one("#ob-ready-summary", Static).update(
                f"You're all set!\n\n"
                f"• AI helper: {preset['label']}\n"
                f"• Model: {self.selected_model or 'none'}\n"
                f"• Privacy: {mode_note}\n"
                f"• Connection: {self.probe_message or 'Ready'}\n\n"
                "You can change these settings anytime in Settings."
            )

    def _prepare_step3(self) -> None:
        preset = PROVIDER_PRESETS[self.selected_provider]
        models = preset["models"]
        model_sel = self.query_one("#ob-model-select", Select)
        if models:
            model_sel.set_options([(lbl, mid) for lbl, mid in models])
            model_sel.value = models[0][1]
            self.selected_model = models[0][1]
            model_sel.display = True
        else:
            model_sel.display = False
            self.selected_model = ""

        needs_key = self.selected_provider in ("gemini", "openai", "anthropic")
        env_key, env_name = get_env_api_key(self.selected_provider)
        self.detected_env_var = env_name if env_key else None
        key_input = self.query_one("#ob-api-key", Input)
        key_label = self.query_one("#ob-key-label", Label)
        storage_label = self.query_one("#ob-storage-label", Label)
        storage_radio = self.query_one("#ob-storage-radio", RadioSet)
        url_box = self.query_one("#ob-key-url", Static)

        if not needs_key:
            self.query_one("#ob-key-info", Static).update(
                "No API key is needed for Local Ollama or Offline mode."
            )
            key_input.display = False
            key_label.display = False
            storage_label.display = False
            storage_radio.display = False
            url_box.update("")
        elif self.detected_env_var:
            self.query_one("#ob-key-info", Static).update(
                f"Detected your key automatically from {self.detected_env_var} — no need to paste it."
            )
            key_input.display = False
            key_label.display = False
            storage_label.display = False
            storage_radio.display = False
            url_box.update("")
        else:
            self.query_one("#ob-key-info", Static).update(
                f"Paste your {preset['label']} API key below. It will never be saved inside your project folder."
            )
            key_input.display = True
            key_label.display = True
            storage_label.display = True
            storage_radio.display = True
            url_box.update(f"Need a key? Get one at: {preset['key_url']}" if preset.get("key_url") else "")

    def on_radio_set_changed(self, event: RadioSet.Changed) -> None:
        if event.radio_set.id == "ob-provider-radio" and event.pressed.id:
            self.selected_provider = event.pressed.id.replace("ob-prov-", "")
            self.query_one("#ob-consent", Checkbox).display = bool(PROVIDER_PRESETS[self.selected_provider]["external"])
        elif event.radio_set.id == "ob-storage-radio" and event.pressed.id:
            self.storage_choice = event.pressed.id.replace("ob-store-", "")

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "ob-model-select" and isinstance(event.value, str):
            self.selected_model = event.value

    @work(thread=True, group="ob-probe", exclusive=True)
    def _run_probe(self) -> None:
        preset = PROVIDER_PRESETS[self.selected_provider]
        cfg = self.config_service.load_saved()
        cfg["chat_provider"] = self.selected_provider
        cfg["chat_model"] = self.selected_model
        cfg["chat_base_url"] = preset["base_url"]
        cfg["external_provider_enabled"] = bool(preset["external"])
        resolved = self.config_service.resolve(cfg)
        ok, msg = probe_chat_connection(
            self.selected_provider,
            config=resolved,
            api_key=self.entered_key or None,
            timeout=10,
        )
        self.app.call_from_thread(self._apply_probe_result, ok, msg)

    def _apply_probe_result(self, ok: bool, msg: str) -> None:
        self.probe_ok = ok
        self.probe_message = msg
        self.query_one("#ob-probe-spinner", LoadingIndicator).display = False
        prefix = "✓ " if ok else "⚠ "
        self.query_one("#ob-probe-status", Static).update(f"{prefix}{msg}")

    def _persist_settings(self) -> None:
        preset = PROVIDER_PRESETS[self.selected_provider]
        saved = self.config_service.load_saved()
        saved["chat_provider"] = self.selected_provider
        saved["chat_model"] = self.selected_model
        saved["chat_base_url"] = preset["base_url"]
        saved["external_provider_enabled"] = bool(preset["external"])
        saved["onboarding_completed"] = True
        self.config_service.save(saved)
        if self.entered_key and not self.detected_env_var and self.selected_provider in ("gemini", "openai", "anthropic"):
            save_api_key(self.selected_provider, self.entered_key, storage=self.storage_choice)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        if bid == "ob-skip":
            saved = self.config_service.load_saved()
            saved["chat_provider"] = "none"
            saved["external_provider_enabled"] = False
            saved["onboarding_completed"] = True
            self.config_service.save(saved)
            self.dismiss({"scan_now": False, "provider": "none"})
        elif bid == "ob-back":
            if self.step > 1:
                self.step -= 1
                self._update_step_ui()
        elif bid == "ob-retry":
            self.query_one("#ob-probe-spinner", LoadingIndicator).display = True
            self.query_one("#ob-probe-status", Static).update("Retrying connection test…")
            self._run_probe()
        elif bid == "ob-next":
            if self.step == 2 and PROVIDER_PRESETS[self.selected_provider]["external"]:
                if not self.query_one("#ob-consent", Checkbox).value:
                    self.notify("Check the privacy box to use a cloud AI, or select Offline/Ollama.", severity="warning")
                    return
            if self.step == 3:
                if self.selected_provider in ("gemini", "openai", "anthropic") and not self.detected_env_var:
                    self.entered_key = self.query_one("#ob-api-key", Input).value.strip()
                    if not self.entered_key:
                        self.notify("Paste an API key or go back to pick Offline mode.", severity="warning")
                        return
            if self.step == 5:
                try:
                    self._persist_settings()
                except Exception as exc:
                    self.notify(str(exc), severity="error")
                    return
                self.dismiss({"scan_now": True, "provider": self.selected_provider})
                return
            self.step += 1
            if self.step == 4 and self.selected_provider == "none":
                self.probe_ok = True
                self.probe_message = "Offline mode ready — no internet needed."
                self.step = 5
            self._update_step_ui()


__all__ = ["OnboardingModal"]
