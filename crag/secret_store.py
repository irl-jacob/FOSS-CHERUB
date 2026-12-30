"""Safe API key lookup and storage: env vars -> OS keyring -> opt-in 0600 file / memory."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Dict, Mapping, Optional, Tuple

from crag.provider_config import default_settings_path

KEYRING_SERVICE = "foss-cherub"

PROVIDER_API_KEY_ENVS: Dict[str, Tuple[str, ...]] = {
    "gemini": ("FOSS_CHERUB_GEMINI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY"),
    "openai": ("FOSS_CHERUB_OPENAI_API_KEY", "OPENAI_API_KEY"),
    "anthropic": ("FOSS_CHERUB_ANTHROPIC_API_KEY", "ANTHROPIC_API_KEY"),
    "openai-compat": ("FOSS_CHERUB_OPENAI_API_KEY", "OPENAI_API_KEY"),
}

_SESSION_KEYS: Dict[str, str] = {}


def credentials_file_path() -> Path:
    """Return user-scoped credentials fallback path (outside any repository)."""
    return default_settings_path().with_name("credentials.json")


def clear_session_keys() -> None:
    """Clear in-memory session-only credentials."""
    _SESSION_KEYS.clear()


def keyring_available() -> bool:
    """Return True when an OS keyring backend is installed and usable."""
    try:
        import keyring
        from keyring.backends.fail import Keyring as FailKeyring

        backend = keyring.get_keyring()
        return not isinstance(backend, FailKeyring)
    except Exception:
        return False


def get_env_api_key(provider: str, env: Optional[Mapping[str, str]] = None) -> Tuple[str, Optional[str]]:
    """Return ``(key, env_var_name)`` if an env var is set for ``provider``."""
    source = os.environ if env is None else env
    for name in PROVIDER_API_KEY_ENVS.get(provider, ()):
        value = source.get(name, "").strip()
        if value:
            return value, name
    return "", None


def _read_credentials_file(path: Optional[Path] = None) -> Dict[str, str]:
    target = path or credentials_file_path()
    if not target.exists():
        return {}
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {str(k): str(v) for k, v in data.items() if isinstance(v, str)}
    except (OSError, ValueError):
        return {}
    return {}


def _write_credentials_file(data: Dict[str, str], path: Optional[Path] = None) -> None:
    target = path or credentials_file_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(data, stream, indent=2)
            stream.write("\n")
    except BaseException:
        if tmp.exists():
            tmp.unlink(missing_ok=True)
        raise
    os.chmod(str(tmp), 0o600)
    tmp.replace(target)


def get_api_key(
    provider: str,
    *,
    env: Optional[Mapping[str, str]] = None,
    creds_path: Optional[Path] = None,
) -> str:
    """Resolve an API key: env var -> session memory -> OS keyring -> 0600 file."""
    env_key, _ = get_env_api_key(provider, env=env)
    if env_key:
        return env_key
    if provider in _SESSION_KEYS:
        return _SESSION_KEYS[provider]
    try:
        import keyring

        stored = keyring.get_password(KEYRING_SERVICE, provider)
        if stored:
            return stored.strip()
    except Exception:
        pass
    file_keys = _read_credentials_file(creds_path)
    return file_keys.get(provider, "").strip()


def save_api_key(
    provider: str,
    api_key: str,
    *,
    storage: str = "keyring",
    creds_path: Optional[Path] = None,
) -> str:
    """Store an API key using the requested backend.

    ``storage`` must be one of ``"keyring"``, ``"session"``, or ``"file"``.
    Raises ``RuntimeError`` when ``storage == "keyring"`` and no OS keyring is available
    (never silently falls back to plaintext on disk).
    Returns the storage backend actually used.
    """
    cleaned = api_key.strip()
    if not cleaned:
        raise ValueError("API key cannot be empty")
    if storage == "session":
        _SESSION_KEYS[provider] = cleaned
        return "session"
    if storage == "keyring":
        try:
            import keyring
            from keyring.errors import KeyringError, NoKeyringError
        except ImportError as exc:
            raise RuntimeError(
                "No OS password vault is available (install optional 'keyring' extra). "
                "Choose session-only memory or explicitly opt in to the private 0600 credentials file."
            ) from exc
        try:
            if not keyring_available():
                raise NoKeyringError("No OS password vault detected")
            keyring.set_password(KEYRING_SERVICE, provider, cleaned)
            _SESSION_KEYS[provider] = cleaned
            return "keyring"
        except (NoKeyringError, KeyringError) as exc:
            raise RuntimeError(
                "No OS password vault is available. Choose session-only memory "
                "or explicitly opt in to the private 0600 credentials file."
            ) from exc
    if storage == "file":
        data = _read_credentials_file(creds_path)
        data[provider] = cleaned
        _write_credentials_file(data, creds_path)
        _SESSION_KEYS[provider] = cleaned
        return "file"
    raise ValueError(f"Unknown key storage backend: {storage}")


def delete_api_key(provider: str, *, creds_path: Optional[Path] = None) -> None:
    """Remove any stored key for ``provider`` from session, keyring, and file."""
    _SESSION_KEYS.pop(provider, None)
    try:
        import keyring

        keyring.delete_password(KEYRING_SERVICE, provider)
    except Exception:
        pass
    target = creds_path or credentials_file_path()
    if target.exists():
        data = _read_credentials_file(target)
        if provider in data:
            del data[provider]
            if data:
                _write_credentials_file(data, target)
            else:
                target.unlink(missing_ok=True)


__all__ = [
    "KEYRING_SERVICE",
    "PROVIDER_API_KEY_ENVS",
    "clear_session_keys",
    "credentials_file_path",
    "delete_api_key",
    "get_api_key",
    "get_env_api_key",
    "keyring_available",
    "save_api_key",
]
