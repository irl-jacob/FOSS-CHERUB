"""Canonical source-file extension to language mapping shared across the repo."""
from pathlib import Path
from typing import Dict, Optional

EXTENSION_TO_LANGUAGE: Dict[str, str] = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
    ".java": "java",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hxx": "cpp",
}

PYTHON_SUFFIXES = frozenset({".py", ".pyw"})
SOURCE_SUFFIXES = frozenset(EXTENSION_TO_LANGUAGE) | frozenset({".go", ".rs", ".rb", ".php", ".cs"})


def language_for_path(path: str | Path) -> Optional[str]:
    """Return canonical language identifier for a file path, or None if unknown."""
    return EXTENSION_TO_LANGUAGE.get(Path(path).suffix.lower())


__all__ = [
    "EXTENSION_TO_LANGUAGE",
    "PYTHON_SUFFIXES",
    "SOURCE_SUFFIXES",
    "language_for_path",
]
