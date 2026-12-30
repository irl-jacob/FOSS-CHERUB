"""Validated nonsecret provider preferences and canonical environment overrides.

Lives in ``crag/`` so adapters and factories share one configuration seam
without importing upward into ``app/``.
"""
import ipaddress
import json
import os
from pathlib import Path
from typing import Any, Dict, Mapping, Optional
from urllib.parse import urlparse

CHAT_PROVIDERS = (
    "none",
    "gemini",
    "openai",
    "anthropic",
    "ollama",
    "openai-compat",
    "qwen-local",
)
EMBEDDING_PROVIDERS = ("ollama", "openai-compat", "sentence-transformers")

DEFAULTS: Dict[str, Any] = {
    "chat_provider": "ollama",
    "chat_model": "",
    "chat_base_url": "",
    "embedding_provider": "sentence-transformers",
    "embedding_model": "",
    "external_provider_enabled": False,
    "onboarding_completed": False,
    "vim_mode": False,
    "theme": "tokyo-night",
    "cve_lookup_enabled": True,
}

ENV: Dict[str, str] = {key: "FOSS_CHERUB_" + key.upper() for key in DEFAULTS}
ENV["embedding_model"] = "FOSS_CHERUB_EMBEDDING_MODEL_ID"
ENV["external_provider_enabled"] = "FOSS_CHERUB_ENABLE_EXTERNAL_PROVIDER"

# Fallback environment aliases recognized when canonical FOSS_CHERUB_* vars are unset.
ENV_ALIASES: Dict[str, tuple[str, ...]] = {
    "chat_model": ("OPENAI_MODEL",),
    "chat_base_url": ("OPENAI_BASE_URL",),
}

OPENAI_API_KEY_ENVS: tuple[str, ...] = ("FOSS_CHERUB_OPENAI_API_KEY", "OPENAI_API_KEY")


def get_openai_api_key(env: Optional[Mapping[str, str]] = None) -> str:
    """Return the configured OpenAI-compatible API key from environment variables."""
    source = os.environ if env is None else env
    for name in OPENAI_API_KEY_ENVS:
        value = source.get(name, "")
        if value:
            return value
    return ""


def default_settings_path() -> Path:
    """Return the user-scoped default settings path outside any repository CWD."""
    config_home = os.getenv("XDG_CONFIG_HOME")
    base = Path(config_home).expanduser() if config_home else Path.home() / ".config"
    return base / "foss-cherub" / "settings.json"


def is_loopback_url(url: str) -> bool:
    """Return True when ``url`` targets a loopback host or IP address."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False
    if host in ("localhost", "localhost.localdomain"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_provider_url(url: str) -> None:
    """Validate that a provider endpoint uses HTTP(S) and is not a link-local/metadata target."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Base URL must be an HTTP(S) URL")
    host = (parsed.hostname or "").strip().lower()
    if host in ("metadata", "metadata.google.internal", "instance-data"):
        raise ValueError("Base URL cannot target cloud metadata endpoints")
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return
    if addr.is_link_local or addr.is_unspecified or addr.is_multicast:
        raise ValueError("Base URL cannot target link-local, unspecified, or multicast addresses")


def _parse_bool(raw: str) -> bool:
    return raw.lower() in ("1", "true", "yes", "on")


class ConfigService:
    """Load, resolve, validate, and persist nonsecret provider preferences."""

    def __init__(self, path: Optional[str | Path] = None):
        env_path = os.getenv("FOSS_CHERUB_SETTINGS_PATH", "").strip()
        self.path = Path(path) if path is not None else (Path(env_path) if env_path else default_settings_path())

    def load_saved(self) -> Dict[str, Any]:
        values = dict(DEFAULTS)
        if self.path.exists():
            try:
                saved = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise ValueError(f"Cannot read settings at {self.path}: {exc}") from exc
            if not isinstance(saved, dict):
                raise ValueError(f"Settings at {self.path} must be a JSON object")
            values.update({k: v for k, v in saved.items() if k in DEFAULTS})
        self.validate(values)
        return values

    def load(self, env: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
        return self.resolve(self.load_saved(), env=env)

    def resolve(
        self,
        preferences: Mapping[str, Any],
        env: Optional[Mapping[str, str]] = None,
    ) -> Dict[str, Any]:
        """Apply runtime environment overrides without changing stored preferences."""
        source = os.environ if env is None else env
        values = dict(DEFAULTS, **preferences)
        for key, env_name in ENV.items():
            raw: Optional[str] = None
            if env_name in source:
                raw = source[env_name]
            else:
                for alias in ENV_ALIASES.get(key, ()):
                    if alias in source:
                        raw = source[alias]
                        break
            if raw is not None:
                values[key] = _parse_bool(raw) if isinstance(DEFAULTS[key], bool) else raw
        self.validate(values)
        return values

    @staticmethod
    def validate(values: Mapping[str, Any]) -> None:
        for key, default in DEFAULTS.items():
            if type(values.get(key)) is not type(default):
                raise ValueError(f"Settings {key} must be a {type(default).__name__}")
        if values["chat_provider"] not in CHAT_PROVIDERS:
            raise ValueError("Unknown chat provider")
        if values["embedding_provider"] not in EMBEDDING_PROVIDERS:
            raise ValueError("Unknown embedding provider")
        url = values["chat_base_url"]
        if url:
            validate_provider_url(url)
        if not isinstance(values["external_provider_enabled"], bool):
            raise ValueError("External provider setting must be a boolean")

    def save(self, values: Mapping[str, Any]) -> None:
        unknown = set(values) - set(DEFAULTS)
        if unknown:
            raise ValueError("Unsupported settings: " + ", ".join(sorted(unknown)))
        merged = dict(DEFAULTS, **values)
        self.validate(merged)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".tmp")
        fd = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(merged, stream, indent=2)
                stream.write("\n")
        except BaseException:
            if temporary.exists():
                temporary.unlink(missing_ok=True)
            raise
        os.chmod(str(temporary), 0o600)
        temporary.replace(self.path)

    def reset(self) -> None:
        self.save(DEFAULTS)


__all__ = [
    "DEFAULTS",
    "ENV",
    "ENV_ALIASES",
    "OPENAI_API_KEY_ENVS",
    "CHAT_PROVIDERS",
    "EMBEDDING_PROVIDERS",
    "ConfigService",
    "default_settings_path",
    "get_openai_api_key",
    "is_loopback_url",
    "validate_provider_url",
]
