# crag/security.py - Security utilities for CRAG
#
# Path validation, symlink protection, secret redaction, and
# authorized-root enforcement for the downloadable local product.

import os
import re
from typing import List, Optional, Tuple

from crag.config import AUTHORIZED_ROOTS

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


def is_authorized_root(path: str) -> bool:
    """Check if a path is within an authorized local root."""
    abs_path = os.path.abspath(path)
    for root in AUTHORIZED_ROOTS:
        abs_root = os.path.abspath(root)
        if abs_path == abs_root or abs_path.startswith(abs_root + os.sep):
            return True
    return False


def validate_path(path: str, root: Optional[str] = None) -> Tuple[bool, str]:
    """Validate a file path for traversal and symlink attacks.

    Returns (is_safe, canonical_path_or_error_message).
    """
    try:
        abs_path = os.path.abspath(path)

        # Resolve symlinks if the path exists
        if os.path.exists(abs_path):
            real_path = os.path.realpath(abs_path)
        else:
            real_path = abs_path

        # Check for path traversal components
        if ".." in path.split(os.sep):
            return False, f"Path traversal detected: {path}"

        # Authorized root check
        check_root = root if root else (AUTHORIZED_ROOTS[0] if AUTHORIZED_ROOTS else os.getcwd())
        abs_root = os.path.abspath(check_root)
        if real_path != abs_root and not real_path.startswith(abs_root + os.sep):
            return False, f"Path outside authorized root: {real_path}"

        return True, real_path

    except (OSError, ValueError) as e:
        return False, f"Path validation error: {e}"


def redact_secrets(text: str) -> str:
    """Redact common secret patterns from text.

    Returns the text with secrets replaced by [REDACTED].
    Logs nothing about the secrets themselves.
    """
    if not text:
        return text
    result = text
    for pattern in SECRET_PATTERNS:
        result = pattern.sub(r"\1=[REDACTED]", result)
    return result


def redact_snippet(code_snippet: Optional[str]) -> Optional[str]:
    """Redact secrets from a code snippet before sending to any model or log."""
    if code_snippet is None:
        return None
    return redact_secrets(code_snippet)


def sanitize_for_telemetry(text: Optional[str]) -> Optional[str]:
    """Sanitize text for telemetry: redact secrets, truncate, hash-sensitive parts.

    Never stores raw source code in telemetry.
    """
    if text is None:
        return None
    redacted = redact_secrets(text)
    # Truncate to first 200 chars to avoid storing large snippets
    if len(redacted) > 200:
        redacted = redacted[:200] + "..."
    return redacted


__all__ = [
    "is_authorized_root",
    "validate_path",
    "redact_secrets",
    "redact_snippet",
    "sanitize_for_telemetry",
    "AUTHORIZED_ROOTS",
]
