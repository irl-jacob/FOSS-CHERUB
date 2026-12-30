"""Small, dependency-free Python AST scanner with deliberately narrow rules."""

import ast
from dataclasses import dataclass
import os
from pathlib import Path
import re
import tokenize
from typing import Any, Dict, List, Tuple

from scanner.languages import PYTHON_SUFFIXES, SOURCE_SUFFIXES

SQL_KEYWORDS = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|WITH)\b", re.IGNORECASE)
MAX_SCAN_FILE_BYTES = 1_000_000
SUBPROCESS_FUNCS = frozenset({"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output", "subprocess.check_call"})
HTTP_CLIENT_FUNCS = frozenset({
    "requests.get", "requests.post", "requests.put", "requests.delete", "requests.patch", "requests.head", "requests.request",
    "httpx.get", "httpx.post", "httpx.put", "httpx.delete", "httpx.patch", "httpx.head", "httpx.request",
})
SAFE_YAML_LOADERS = frozenset({"SafeLoader", "CSafeLoader", "BaseLoader"})


@dataclass(frozen=True)
class NativeFinding:
    """Typed finding produced by the native Python AST scanner."""

    path: str
    line: int
    cwe: str
    message: str
    snippet: str
    severity: str = "HIGH"

    def to_legacy_dict(self) -> Dict[str, Any]:
        """Serialize to the Semgrep-compatible dictionary shape expected by legacy callers."""
        return {
            "path": self.path,
            "start": {"line": self.line},
            "extra": {
                "message": self.message,
                "metadata": {"cwe": self.cwe, "severity": self.severity},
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


def _is_dynamic_expr(node: ast.AST) -> bool:
    if isinstance(node, (ast.JoinedStr, ast.BinOp)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def _kwarg(node: ast.Call, name: str) -> ast.AST | None:
    for kw in node.keywords:
        if kw.arg == name:
            return kw.value
    return None


class _FunctionRules(ast.NodeVisitor):
    """Rules operate per function and track local dynamic SQL/command variables."""

    def __init__(self, path: Path, source: str):
        self.path = path
        self.source_lines = source.splitlines()
        self.findings: List[NativeFinding] = []
        self.dynamic_sql: set[str] = set()
        self.dynamic_cmd: set[str] = set()

    def _add(self, node: ast.AST, cwe: str, message: str, severity: str = "HIGH") -> None:
        line = getattr(node, "lineno", 1)
        snippet = self.source_lines[line - 1] if 1 <= line <= len(self.source_lines) else ""
        self.findings.append(NativeFinding(str(self.path), line, cwe, message, snippet, severity=severity))

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_scope(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def _visit_scope(self, node: ast.AST) -> None:
        prev_sql, prev_cmd = self.dynamic_sql, self.dynamic_cmd
        self.dynamic_sql = set()
        self.dynamic_cmd = set()
        for statement in getattr(node, "body", []):
            self.visit(statement)
        self.dynamic_sql, self.dynamic_cmd = prev_sql, prev_cmd

    def _record_assignment(self, target: ast.AST, value: ast.AST) -> None:
        if not isinstance(target, ast.Name):
            return
        dynamic_expr = _is_dynamic_expr(value)
        dynamic_query = dynamic_expr and bool(SQL_KEYWORDS.search(_sql_text(value)))
        if dynamic_query or (isinstance(value, ast.Name) and value.id in self.dynamic_sql):
            self.dynamic_sql.add(target.id)
        else:
            self.dynamic_sql.discard(target.id)

        if dynamic_expr or (isinstance(value, ast.Name) and value.id in self.dynamic_cmd):
            self.dynamic_cmd.add(target.id)
        else:
            self.dynamic_cmd.discard(target.id)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            self._record_assignment(target, node.value)
        self.visit(node.value)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self._record_assignment(node.target, node.value)
            self.visit(node.value)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if isinstance(node.target, ast.Name) and isinstance(node.op, ast.Add):
            if bool(SQL_KEYWORDS.search(_sql_text(node.value))) or node.target.id in self.dynamic_sql:
                self.dynamic_sql.add(node.target.id)
            self.dynamic_cmd.add(node.target.id)
        self.visit(node.value)

    def visit_Call(self, node: ast.Call) -> None:
        name = _call_name(node.func)
        if name in {"eval", "exec"}:
            arg = node.args[0] if node.args else (_kwarg(node, "source") or _kwarg(node, "expression"))
            if arg is not None and not isinstance(arg, ast.Constant):
                self._add(node, "CWE-95", f"Dynamic code execution through {name}()", "HIGH")
        elif name in {"os.system", "os.popen"}:
            arg = node.args[0] if node.args else None
            if arg is not None and (
                _is_dynamic_expr(arg) or (isinstance(arg, ast.Name) and arg.id in self.dynamic_cmd)
            ):
                self._add(node, "CWE-78", f"Dynamic command passed to {name}()", "HIGH")
        elif name in SUBPROCESS_FUNCS:
            shell_kw = _kwarg(node, "shell")
            if isinstance(shell_kw, ast.Constant) and shell_kw.value is True:
                arg = node.args[0] if node.args else _kwarg(node, "args")
                if arg is not None and not isinstance(arg, ast.Constant):
                    self._add(node, "CWE-78", f"Command execution with shell=True via {name}()", "HIGH")
        elif name.endswith((".execute", ".executemany", ".executescript")) or name == "sqlalchemy.text":
            query = node.args[0] if node.args else _kwarg(node, "sql")
            if query is not None and len(node.args) <= 1:
                unsafe = (isinstance(query, ast.Name) and query.id in self.dynamic_sql) or (
                    _is_dynamic_expr(query) and bool(SQL_KEYWORDS.search(_sql_text(query)))
                )
                if unsafe:
                    self._add(node, "CWE-89", "Dynamic SQL passed to execute() without bound parameters", "HIGH")
        elif name in {"pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "marshal.loads", "marshal.load"}:
            self._add(node, "CWE-502", f"Insecure deserialization via {name}()", "HIGH")
        elif name == "yaml.load":
            loader = _kwarg(node, "Loader") or (node.args[1] if len(node.args) >= 2 else None)
            loader_name = _call_name(loader).split(".")[-1] if loader is not None else ""
            if loader_name not in SAFE_YAML_LOADERS:
                self._add(node, "CWE-502", "Unsafe yaml.load() without SafeLoader", "HIGH")
        elif name in HTTP_CLIENT_FUNCS:
            verify = _kwarg(node, "verify")
            if isinstance(verify, ast.Constant) and verify.value is False:
                self._add(node, "CWE-295", f"TLS certificate verification disabled (verify=False) in {name}()", "MEDIUM")
        self.generic_visit(node)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        prev_sql, prev_cmd = self.dynamic_sql, self.dynamic_cmd
        self.dynamic_sql = set()
        self.dynamic_cmd = set()
        self.visit(node.body)
        self.dynamic_sql, self.dynamic_cmd = prev_sql, prev_cmd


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
            if path.stat().st_size > MAX_SCAN_FILE_BYTES:
                raise ValueError(f"file exceeds {MAX_SCAN_FILE_BYTES} bytes")
            with tokenize.open(path) as stream:
                source = stream.read()
            tree = ast.parse(source, filename=str(path))
        except (OSError, UnicodeError, SyntaxError, ValueError) as exc:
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
