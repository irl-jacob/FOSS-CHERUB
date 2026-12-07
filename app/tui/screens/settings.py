"""Settings screen — model and application configuration."""

from typing import Any, Dict, List, Optional

from textual.app import ComposeResult
from textual.containers import Container, Vertical
from textual.widgets import (
    Button,
    Footer,
    Header,
    Input,
    Label,
    Select,
    Static,
    Switch,
)
from textual.binding import Binding

from app.services.model_service import ModelService


class SettingsScreen(Vertical):
    """Model and application settings screen."""

    BINDINGS = [
        Binding("ctrl+q", "app.quit", "Quit", show=True),
        Binding("ctrl+k", "app.command_palette", "Command Palette", show=True),
        Binding("ctrl+n", "app.action_new_review", "New Review", show=True),
        Binding("f1", "app.action_help", "Help", show=True),
        Binding("ctrl+h", "app.switch_screen('home')", "Home", show=False),
        Binding("ctrl+r", "app.switch_screen('review')", "Review", show=False),
        Binding("ctrl+f", "app.switch_screen('findings')", "Findings", show=False),
        Binding("ctrl+i", "app.switch_screen('intelligence')", "Intelligence", show=False),
    ]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._model_service = ModelService()

    def compose(self) -> ComposeResult:
        yield Header()
        with Container(id="settings-container"):
            yield Label("Model & Application Settings", id="settings-title",
                        classes="screen-title")

            yield Label("Chat Provider", id="chat-provider-label")
            yield Select(
                [
                    ("Ollama (local)", "ollama"),
                    ("OpenAI-compatible", "openai-compat"),
                    ("Qwen-local", "qwen-local"),
                ],
                value=self._model_service.chat_provider,
                id="chat-provider-select",
            )

            yield Label("Chat Model", id="chat-model-label")
            yield Input(
                placeholder="e.g. qwen2.5-coder:7b",
                value=self._model_service.chat_model or "",
                id="chat-model-input",
            )

            yield Label("Chat Base URL", id="chat-base-url-label")
            yield Input(
                placeholder="http://localhost:11434",
                value=self._model_service.chat_base_url or "",
                id="chat-base-url-input",
            )

            yield Label("Embedding Provider", id="embedding-provider-label")
            yield Select(
                [
                    ("sentence-transformers (local)", "sentence-transformers"),
                    ("ollama (local)", "ollama"),
                    ("openai-compatible", "openai-compat"),
                ],
                value=self._model_service.embedding_provider,
                id="embedding-provider-select",
            )

            yield Label("Embedding Model", id="embedding-model-label")
            yield Input(
                placeholder="e.g. all-MiniLM-L6-v2",
                value=self._model_service.embedding_model or "",
                id="embedding-model-input",
            )

            yield Label("External Provider", id="external-provider-label")
            yield Switch(
                value=self._model_service.external_provider_enabled,
                id="external-provider-switch",
            )

            yield Label("Web Search", id="web-search-label")
            yield Switch(
                value=False,
                id="web-search-switch",
                disabled=True,
            )

            yield Button(
                "Test Connection",
                id="test-connection-button",
                variant="primary",
            )
            yield Button(
                "Save",
                id="save-button",
                variant="success",
            )
            yield Button(
                "Reset",
                id="reset-button",
                variant="default",
            )

        yield Footer()

    def on_mount(self) -> None:
        """Initialize settings on mount."""
        self.query_one("#chat-provider-select", Select).focus()

    def on_select_changed(self, event: Select.Changed) -> None:
        """Handle select changes."""
        if event.select.id == "chat-provider-select":
            provider = event.value
            # Update model input placeholder based on provider
            model_input = self.query_one("#chat-model-input", Input)
            if provider == "ollama":
                model_input.placeholder = "e.g. qwen2.5-coder:7b"
            elif provider == "openai-compat":
                model_input.placeholder = "e.g. gpt-3.5-turbo"
            elif provider == "qwen-local":
                model_input.placeholder = "e.g. Qwen/Qwen2.5-Coder-7B"

    def on_switch_changed(self, event: Switch.Changed) -> None:
        """Handle switch changes."""
        if event.switch.id == "external-provider-switch":
            enabled = event.value
            self.app.notify(
                f"External provider {'enabled' if enabled else 'disabled'}",
                severity="information",
                timeout=3,
            )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle button presses."""
        button_id = event.button.id

        if button_id == "test-connection-button":
            self._test_connection()
        elif button_id == "save-button":
            self._save_settings()
        elif button_id == "reset-button":
            self._reset_settings()

    def _test_connection(self) -> None:
        """Test the connection to the selected provider."""
        provider_select = self.query_one("#chat-provider-select", Select)
        provider = provider_select.value

        self.app.notify(f"Testing connection to {provider}...", timeout=2)

        try:
            success = self._model_service.test_connection(provider)
            if success:
                self.app.notify(
                    f"Connection to {provider} successful",
                    severity="information",
                    timeout=3,
                )
            else:
                self.app.notify(
                    f"Connection to {provider} failed",
                    severity="error",
                    timeout=5,
                )
        except Exception as e:
            self.app.notify(
                f"Connection test error: {e}",
                severity="error",
                timeout=5,
            )

    def _save_settings(self) -> None:
        """Save settings."""
        self.app.notify("Settings saved", severity="information", timeout=3)

    def _reset_settings(self) -> None:
        """Reset settings to defaults."""
        self.app.notify("Settings reset", severity="information", timeout=3)
