# crag/indexing/git_tracker.py - Git snapshot tracking for CRAG indexing
#
# Differentiates three git states:
#   - HEAD commit (last committed state)
#   - Git index / staged state
#   - Unstaged working-tree state
#
# All operations are read-only (git show, git log, git ls-files). No push,
# fetch, or remote credential handling.

import hashlib
import subprocess
from typing import Dict, Optional, Tuple


class GitTracker:
    """Tracks repository git state for snapshot-aware indexing."""

    def __init__(self, repo_path: str):
        self.repo_path = repo_path
        self._is_git_repo: Optional[bool] = None

    def is_git_repo(self) -> bool:
        if self._is_git_repo is None:
            try:
                subprocess.run(
                    ["git", "-C", self.repo_path, "rev-parse", "--is-inside-work-tree"],
                    capture_output=True,
                    check=True,
                )
                self._is_git_repo = True
            except (subprocess.CalledProcessError, FileNotFoundError):
                self._is_git_repo = False
        return self._is_git_repo

    def _run(
        self, args: list, check: bool = False
    ) -> subprocess.CompletedProcess:
        return subprocess.run(
            args,
            cwd=self.repo_path,
            capture_output=True,
            text=True,
            check=check,
        )

    def get_head_commit(self) -> Optional[str]:
        """Return HEAD commit SHA, or None if not a git repo / no commits."""
        if not self.is_git_repo():
            return None
        result = self._run(["git", "rev-parse", "HEAD"])
        if result.returncode != 0:
            return None
        return result.stdout.strip() or None

    def get_index_tree_sha(self) -> Optional[str]:
        """Return the git index (staged) tree SHA."""
        if not self.is_git_repo():
            return None
        result = self._run(["git", "write-tree"])
        if result.returncode != 0:
            return None
        return result.stdout.strip() or None

    def get_working_tree_sha(self) -> Optional[str]:
        """Return a content hash of the working tree (unstaged changes included).

        This is not a git object SHA; it's a computed hash over all tracked
        files' current contents, used to detect uncommitted changes.
        """
        if not self.is_git_repo():
            return None
        # Get list of tracked files
        result = self._run(["git", "ls-files"])
        if result.returncode != 0:
            return None
        files = [f for f in result.stdout.splitlines() if f]
        if not files:
            return hashlib.sha256(b"").hexdigest()

        # Hash each file's current content
        hasher = hashlib.sha256()
        for f in sorted(files):
            fpath = f"{self.repo_path}/{f}"
            try:
                with open(fpath, "rb") as fh:
                    hasher.update(f.encode("utf-8"))
                    hasher.update(b"\0")
                    hasher.update(fh.read())
                    hasher.update(b"\0")
            except (OSError, IOError):
                continue
        return hasher.hexdigest()

    def is_dirty(self) -> bool:
        """Return True if there are unstaged or untracked changes."""
        if not self.is_git_repo():
            return False
        result = self._run(["git", "status", "--porcelain"])
        return bool(result.stdout.strip())

    def get_tracked_files(self) -> list:
        """Return list of tracked file paths relative to repo root."""
        if not self.is_git_repo():
            return []
        result = self._run(["git", "ls-files"])
        if result.returncode != 0:
            return []
        return [f for f in result.stdout.splitlines() if f]

    def show_file_at_head(self, path: str) -> Optional[str]:
        """Return file content at HEAD commit, or None if not available."""
        if not self.is_git_repo():
            return None
        head = self.get_head_commit()
        if head is None:
            return None
        result = self._run(["git", "show", f"{head}:{path}"])
        if result.returncode != 0:
            return None
        return result.stdout

    def show_file_at_index(self, path: str) -> Optional[str]:
        """Return file content from git index (staged state)."""
        if not self.is_git_repo():
            return None
        result = self._run(["git", "show", f":{path}"])
        if result.returncode != 0:
            return None
        return result.stdout

    def read_working_tree_file(self, path: str) -> Optional[str]:
        """Read file content from the working tree (filesystem)."""
        full_path = f"{self.repo_path}/{path}"
        try:
            with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                return f.read()
        except (OSError, IOError):
            return None

    def get_file_content_by_snapshot_type(
        self, path: str, snapshot_type: str
    ) -> Optional[str]:
        """Dispatch file content reading based on snapshot type.

        HEAD      -> git show HEAD:path
        INDEX     -> git show :path (staged)
        WORKING_TREE -> filesystem read (current content)
        UNTRACKED -> filesystem read (not in git index)
        """
        if snapshot_type == "HEAD":
            return self.show_file_at_head(path)
        elif snapshot_type == "INDEX":
            return self.show_file_at_index(path)
        elif snapshot_type in ("WORKING_TREE", "UNTRACKED"):
            return self.read_working_tree_file(path)
        return None

    def get_snapshot_state(self) -> Dict[str, Optional[str]]:
        """Return the full git snapshot state dictionary."""
        return {
            "head_commit": self.get_head_commit(),
            "index_tree_sha": self.get_index_tree_sha(),
            "working_tree_sha": self.get_working_tree_sha(),
            "is_dirty": self.is_dirty(),
        }


__all__ = ["GitTracker"]
