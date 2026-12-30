# crag/security.py - Security utilities for CRAG
#
# Path validation, symlink protection, secret redaction, and
# authorized-root enforcement for the downloadable local product.

import os
import re
from pathlib import Path
from typing import List, Mapping, Optional, Tuple

# Common secret patterns to redact from snippets before logging/model prompts
SECRET_PATTERNS: List[re.Pattern] = [
    re.compile(r'(?i)(password|passwd|pwd)\s*[:=]\s*["\']?[^\s"\']+'),
    re.compile(r'(?i)(api[_-]?key|apikey)\s*[:=]\s*["\']?[^\s"\']+'),
    re.compile(r'(?i)(secret[_-]?key|secretkey)\s*[:=]\s*["\']?[^\s"\']+'),
    re.compile(r'(?i)(token|access[_-]?token)\s*[:=]\s*["\']?[^\s"\']+'),
    re.compile(r'(?i)(private[_-]?key|privatekey)\s*[:=]\s*["\']?[^\s"\']+'),
    re.compile(r'(?i)(client[_-]?secret|clientsecret)\s*[:=]\s*["\']?[^\s"\']+'),
    re.compile(r'(?i)(auth[_-]?token|authtoken)\s*[:=]\s*["\']?[^\s"\']+'),
    re.compile(r'(?i)(SESSION[_-]?ID|sessionid)\s*[:=]\s*["\']?[^\s"\']+'),
]

# Standalone token, private-key, and credentialed-URL patterns
STANDALONE_SECRET_RULES: List[Tuple[re.Pattern, str]] = [
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(
            r"\b((?:https?|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?|amqp)://)([^:\s/@]+):([^@\s]+)@",
            re.IGNORECASE,
        ),
        r"\1\2:[REDACTED]@",
    ),
    (re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\b(sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,})\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
]

MAX_REPO_FILE_BYTES = 1_000_000


def get_authorized_roots(env: Optional[Mapping[str, str]] = None) -> List[str]:
    """Resolve authorized repository roots dynamically from environment or cwd."""
    source = os.environ if env is None else env
    raw = source.get("FOSS_CHERUB_AUTHORIZED_ROOTS", "")
    roots = [item.strip() for item in raw.split(",") if item.strip()]
    return roots or [os.getcwd()]


def _canonical_root(path: str) -> str:
    return os.path.realpath(os.path.abspath(path))


def _is_within_root(candidate: str, root: str) -> bool:
    return candidate == root or candidate.startswith(root.rstrip(os.sep) + os.sep)


def is_authorized_root(path: str, roots: Optional[List[str]] = None) -> bool:
    """Check if a path is within any authorized local root (after realpath resolution)."""
    candidate = _canonical_root(path)
    allowed = roots if roots is not None else get_authorized_roots()
    return any(_is_within_root(candidate, _canonical_root(root)) for root in allowed)


def validate_path(
    path: str, root: Optional[str] = None, *, roots: Optional[List[str]] = None
) -> Tuple[bool, str]:
    """Validate a file path for traversal and symlink attacks against allowed roots.

    When ``root`` is provided, checks only that root; otherwise checks every
    configured authorized root dynamically.
    Returns ``(is_safe, canonical_path_or_error_message)``.
    """
    try:
        if ".." in path.split(os.sep):
            return False, f"Path traversal detected: {path}"

        real_path = _canonical_root(path)
        allowed = [root] if root is not None else (roots if roots is not None else get_authorized_roots())
        if not any(_is_within_root(real_path, _canonical_root(r)) for r in allowed):
            return False, f"Path outside authorized root: {real_path}"

        return True, real_path
    except (OSError, ValueError) as exc:
        return False, f"Path validation error: {exc}"


def authorize_repo_path(
    repo_path: str,
    *,
    roots: Optional[List[str]] = None,
    must_exist_dir: bool = False,
) -> str:
    """Authorize and canonicalize a repository path in a single call.

    Raises ``ValueError`` with a user-facing diagnostic on failure.
    """
    allowed = roots if roots is not None else get_authorized_roots()
    if not is_authorized_root(repo_path, roots=allowed):
        raise ValueError(
            f"Repository path not authorized: {repo_path}\nAuthorized roots: {allowed}"
        )
    ok, result = validate_path(repo_path, roots=allowed)
    if not ok:
        raise ValueError(f"Path validation failed: {result}")
    if must_exist_dir and not Path(result).is_dir():
        raise ValueError("Repository must be an existing directory")
    return result


def resolve_repo_file(
    repo_root: str | Path,
    relative_path: str | Path,
    *,
    max_bytes: int = MAX_REPO_FILE_BYTES,
    must_exist: bool = True,
) -> Path:
    """Resolve a repository-relative file safely inside ``repo_root``."""
    root = Path(repo_root).resolve()
    target = (root / relative_path).resolve()
    if not target.is_relative_to(root):
        raise ValueError("File path is outside the repository")
    if must_exist and not target.is_file():
        raise ValueError("File must be an existing regular repository file")
    if target.exists() and target.stat().st_size > max_bytes:
        raise ValueError("File exceeds maximum allowed size")
    return target


def redact_secrets(text: str) -> str:
    """Redact common secret patterns from text."""
    if not text:
        return text
    result = text
    for pattern, replacement in STANDALONE_SECRET_RULES:
        result = pattern.sub(replacement, result)
    for pattern in SECRET_PATTERNS:
        result = pattern.sub(r"\1=[REDACTED]", result)
    return result


def escape_prompt_delimiters(text: str) -> str:
    """Escape code-fence and tag delimiters inside untrusted repository text."""
    if not text:
        return ""
    return (
        text.replace("```", "`\u200b``")
        .replace("</untrusted_code>", "</untrusted_code\u200b>")
        .replace("</retrieved_context>", "</retrieved_context\u200b>")
    )


def redact_snippet(code_snippet: Optional[str]) -> Optional[str]:
    """Redact secrets from a code snippet before sending to any model or log."""
    if code_snippet is None:
        return None
    return redact_secrets(code_snippet)


def sanitize_for_telemetry(text: Optional[str]) -> Optional[str]:
    """Sanitize text for telemetry: redact secrets, truncate, hash-sensitive parts."""
    if text is None:
        return None
    redacted = redact_secrets(text)
    if len(redacted) > 200:
        redacted = redacted[:200] + "..."
    return redacted


# Note: kept only for backwards compatibility; prefer get_authorized_roots().
def __getattr__(name: str):
    if name == "AUTHORIZED_ROOTS":
        return get_authorized_roots()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "MAX_REPO_FILE_BYTES",
    "get_authorized_roots",
    "is_authorized_root",
    "validate_path",
    "authorize_repo_path",
    "resolve_repo_file",
    "redact_secrets",
    "redact_snippet",
    "escape_prompt_delimiters",
    "sanitize_for_telemetry",
]
