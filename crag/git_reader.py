"""Safe read-only Git inspection helpers shared across CLI, TUI, and review flows."""
from pathlib import Path
import re
import subprocess
from typing import Dict, List, Optional, Set, Tuple

DEFAULT_TIMEOUT = 90
DEFAULT_BLOB_LIMIT = 1_000_000


def git(repo: str | Path, *args: str, timeout: int = DEFAULT_TIMEOUT) -> bytes:
    """Run a read-only git command with literal pathspecs and no external diff/textconv."""
    proc = subprocess.run(
        ["git", "--literal-pathspecs", "-C", str(repo), *args],
        capture_output=True,
        timeout=timeout,
    )
    if proc.returncode:
        raise ValueError("Git operation failed: " + args[0])
    return proc.stdout


def resolve_commit(repo: str | Path, ref: str) -> str:
    """Resolve a revision reference to a canonical commit SHA."""
    return git(repo, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode().strip()


def merge_base(repo: str | Path, base_sha: str, head_sha: str) -> str:
    """Return the merge-base commit SHA between two resolved commits."""
    return git(repo, "merge-base", base_sha, head_sha).decode().strip()


def read_blob(repo: str | Path, sha: str, path: str, limit: int = DEFAULT_BLOB_LIMIT) -> bytes:
    """Read a regular file blob from an immutable commit within the size limit."""
    spec = f"{sha}:{path}"
    entry = git(repo, "ls-tree", "-z", sha, "--", path)
    if not entry.startswith((b"100644 blob ", b"100755 blob ")):
        raise ValueError("missing or non-regular file")
    if int(git(repo, "cat-file", "-s", spec)) > limit:
        raise ValueError("exceeds size limit")
    return git(repo, "cat-file", "blob", spec)


def diff_name_status(repo: str | Path, base_sha: str, head_sha: str) -> List[Dict[str, Optional[str]]]:
    """List changed files with status and rename tracking between two commits."""
    raw = git(
        repo,
        "diff",
        "--name-status",
        "--no-ext-diff",
        "--no-textconv",
        "-z",
        "-M",
        base_sha,
        head_sha,
    ).decode("utf-8", errors="surrogateescape")
    fields = iter(raw.split("\0"))
    changes: List[Dict[str, Optional[str]]] = []
    for status in fields:
        if not status:
            break
        path = next(fields)
        old_path: Optional[str] = None
        if status.startswith("R"):
            old_path, path = path, next(fields)
        changes.append({"path": path, "status": status, "previous_path": old_path})
    return changes


def diff_file_patch(
    repo: str | Path,
    base_sha: str,
    head_sha: str,
    path: str,
    previous_path: Optional[str] = None,
) -> bytes:
    """Return a zero-context patch for a single file (including rename source if any)."""
    paths: Tuple[str, ...] = (path, previous_path) if previous_path else (path,)
    return git(repo, "diff", "--no-ext-diff", "--no-textconv", "-M", "-U0", base_sha, head_sha, "--", *paths)


def diff_text(
    repo: str | Path,
    *,
    staged: bool = False,
    worktree: bool = False,
    base: Optional[str] = None,
    timeout: int = 30,
) -> str:
    """Return a safe unified diff for staged, worktree, HEAD, or base..HEAD changes."""
    base_args = ("diff", "--no-ext-diff", "--no-textconv")
    if base:
        args = (*base_args, base, "HEAD", "--")
    elif staged:
        args = (*base_args, "--cached", "--")
    elif worktree:
        args = (*base_args, "--")
    else:
        args = (*base_args, "HEAD", "--")
    return git(repo, *args, timeout=timeout).decode("utf-8", errors="replace")


def changed_lines(patch: bytes) -> Set[int]:
    """Extract added/modified destination line numbers from a unified diff patch."""
    lines: Set[int] = set()
    for match in re.finditer(rb"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", patch, re.M):
        start = int(match[1])
        lines.update(range(start, start + int(match[2] or 1)))
    return lines


def extract_changed_files(diff_content: str) -> List[str]:
    """Extract unique non-null file paths referenced in a unified diff."""
    files: List[str] = []
    for line in diff_content.splitlines():
        match = re.match(r"^(?:\+\+\+|---) (?:a/|b/)?(.+)$", line)
        if match:
            path = match.group(1)
            if path != "/dev/null" and path not in files:
                files.append(path)
    return files


__all__ = [
    "DEFAULT_TIMEOUT",
    "DEFAULT_BLOB_LIMIT",
    "git",
    "resolve_commit",
    "merge_base",
    "read_blob",
    "diff_name_status",
    "diff_file_patch",
    "diff_text",
    "changed_lines",
    "extract_changed_files",
]
