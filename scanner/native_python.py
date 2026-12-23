"""Small, dependency-free Python AST scanner with deliberately narrow rules."""

import ast
from dataclasses import dataclass
import os
from pathlib import Path
import re
import tokenize
from typing import Any, Dict, List, Tuple

from scanner.languages import PYTHON_SUFFIXES, SOURCE_SUFFIXES

SQL_KEYWORDS = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE)\b", re.IGNORECASE)


@dataclass(frozen=True)
class NativeFinding:
    """Typed finding produced by the native Python AST scanner."""

    path: str
    line: int
    cwe: str
    message: str
    snippet: str

    def to_legacy_dict(self) -> Dict[str, Any]:
        """Serialize to the Semgrep-compatible dictionary shape expected by legacy callers."""
        return {
            "path": self.path,
            "start": {"line": self.line},
            "extra": {
                "message": self.message,
                "metadata": {"cwe": self.cwe},
                "line": self.snippet,
            },
        }


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _sql_text(node: ast.AST) -> str:
    return " ".join(
        child.value for child in ast.walk(node)
        if isinstance(child, ast.Constant) and isinstance(child.value, str)
    )


class _FunctionRules(ast.NodeVisitor):
    """Rules operate per function and intentionally track only simple local aliases."""

    def __init__(self, path: Path, source: str):
        self.path = path
        self.source_lines = source.splitlines()
        self.findings: List[NativeFinding] = []
        self.dynamic_sql: set[str] = set()

    def _add(self, node: ast.AST, cwe: str, message: str) -> None:
        line = getattr(node, "lineno", 1)
        snippet = self.source_lines[line - 1] if 1 <= line <= len(self.source_lines) else ""
        self.findings.append(NativeFinding(str(self.path), line, cwe, message, snippet))

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_scope(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def _visit_scope(self, node: ast.AST) -> None:
        previous = self.dynamic_sql
        self.dynamic_sql = set()
        for statement in getattr(node, "body", []):
            self.visit(statement)
        self.dynamic_sql = previous

    def visit_Assign(self, node: ast.Assign) -> None:
        value = node.value
        dynamic_query = isinstance(value, (ast.JoinedStr, ast.BinOp)) and bool(SQL_KEYWORDS.search(_sql_text(value)))
        for target in node.targets:
            if isinstance(target, ast.Name):
                if dynamic_query:
                    self.dynamic_sql.add(target.id)
                elif isinstance(value, ast.Name) and value.id in self.dynamic_sql:
                    self.dynamic_sql.add(target.id)
                else:
                    self.dynamic_sql.discard(target.id)
        self.visit(value)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self.visit(ast.Assign(targets=[node.target], value=node.value))

    def visit_Call(self, node: ast.Call) -> None:
        name = _call_name(node.func)
        if name in {"eval", "exec"} and node.args and not isinstance(node.args[0], ast.Constant):
            self._add(node, "CWE-95", f"Dynamic code execution through {name}()")
        elif name == "os.system" and node.args and isinstance(node.args[0], (ast.BinOp, ast.JoinedStr)):
            self._add(node, "CWE-78", "Dynamic command passed to os.system()")
        elif name.endswith(".execute") and node.args and len(node.args) == 1:
            query = node.args[0]
            unsafe = (isinstance(query, ast.Name) and query.id in self.dynamic_sql) or (
                isinstance(query, (ast.BinOp, ast.JoinedStr)) and bool(SQL_KEYWORDS.search(_sql_text(query)))
            )
            if unsafe:
                self._add(node, "CWE-89", "Dynamic SQL passed to execute() without bound parameters")
        self.generic_visit(node)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        previous, self.dynamic_sql = self.dynamic_sql, set()
        self.visit(node.body)
        self.dynamic_sql = previous


def scan_python_source(
    path: str | Path,
    source: str,
    tree: ast.AST | None = None,
) -> List[NativeFinding]:
    """Scan in-memory Python source and return typed ``NativeFinding`` objects."""
    parsed = tree if tree is not None else ast.parse(source, filename=str(path))
    visitor = _FunctionRules(Path(path), source)
    visitor.visit(parsed)
    return visitor.findings


def scan_python(target: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any], List[str]]:
    """Scan Python files and return legacy finding dicts, coverage, and warnings."""
    root = Path(target).resolve()
    python_files = []
    other_sources = []
    excluded = {".git", ".venv", "venv", "__pycache__", "node_modules"}

    def files():
        if root.is_file():
            yield root
            return
        for base, dirs, names in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in excluded)
            for name in sorted(names):
                yield Path(base) / name

    for path in files():
        suffix = path.suffix.lower()
        if suffix not in SOURCE_SUFFIXES or path.is_symlink() or not path.is_file():
            continue
        if suffix in PYTHON_SUFFIXES:
            python_files.append(path)
        else:
            other_sources.append(path)

    warnings: List[str] = []
    findings: List[Dict[str, Any]] = []
    scanned = 0
    skipped = 0
    for path in python_files:
        try:
            with tokenize.open(path) as stream:
                source = stream.read()
            tree = ast.parse(source, filename=str(path))
        except (OSError, UnicodeError, SyntaxError) as exc:
            skipped += 1
            warnings.append(f"Skipped {path}: {exc}")
            continue
        scanned += 1
        findings.extend(f.to_legacy_dict() for f in scan_python_source(path, source, tree))

    coverage = {
        "python_files_found": len(python_files),
        "python_files_scanned": scanned,
        "python_files_skipped": skipped,
        "unsupported_source_files": len(other_sources),
        "unsupported_languages": sorted({p.suffix.lower().lstrip(".") for p in other_sources}),
    }
    if other_sources:
        warnings.append(
            f"Native scanner currently analyzes Python only; {len(other_sources)} source file(s) "
            f"were not scanned ({', '.join(coverage['unsupported_languages'])})."
        )
    return findings, coverage, warnings


__all__ = [
    "PYTHON_SUFFIXES",
    "SOURCE_SUFFIXES",
    "NativeFinding",
    "scan_python",
    "scan_python_source",
]
