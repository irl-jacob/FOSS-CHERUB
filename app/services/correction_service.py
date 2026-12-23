"""Reviewable source corrections tied to the exact file content inspected."""
from dataclasses import dataclass
from difflib import unified_diff
from hashlib import sha256
from pathlib import Path

from crag.security import resolve_repo_file


@dataclass(frozen=True)
class CorrectionPreview:
    path: str
    original_sha256: str
    original_text: str
    proposed_text: str
    diff: str


class CorrectionService:
    def __init__(self, root):
        self.root = Path(root).resolve()

    def _target(self, relative_path):
        return resolve_repo_file(self.root, relative_path, must_exist=True)

    def preview(self, relative_path, original_snippet, replacement):
        if not original_snippet or not replacement or original_snippet == replacement:
            raise ValueError("Select source evidence and enter a different replacement")
        path = self._target(relative_path)
        source = path.read_text(encoding="utf-8")
        if source.count(original_snippet) != 1:
            raise ValueError("Source snippet must occur exactly once; inspect the file before correcting")
        proposed = source.replace(original_snippet, replacement, 1)
        if path.suffix in {".py", ".pyw"}:
            try:
                compile(proposed, str(path), "exec")
            except SyntaxError as exc:
                raise ValueError(f"Invalid Python at line {exc.lineno}: {exc.msg}") from exc
        diff = "".join(unified_diff(source.splitlines(keepends=True), proposed.splitlines(keepends=True),
                                    fromfile="a/" + relative_path, tofile="b/" + relative_path))
        return CorrectionPreview(relative_path, sha256(source.encode()).hexdigest(), source, proposed, diff)

    def apply(self, preview):
        path = self._target(preview.path)
        current = path.read_text(encoding="utf-8")
        if sha256(current.encode()).hexdigest() != preview.original_sha256:
            raise ValueError("File changed since preview; generate a fresh diff")
        path.write_text(preview.proposed_text, encoding="utf-8")

    def undo(self, preview):
        path = self._target(preview.path)
        if path.read_text(encoding="utf-8") != preview.proposed_text:
            raise ValueError("File changed since apply; inspect it before undoing")
        path.write_text(preview.original_text, encoding="utf-8")
