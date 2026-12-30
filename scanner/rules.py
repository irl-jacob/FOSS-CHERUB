"""Multi-language deterministic SAST rules (Python, JS/TS, Java, C/C++, Secrets, Workflows)."""

from __future__ import annotations

import ast
import os
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from crag.security import MAX_REPO_FILE_BYTES, STANDALONE_SECRET_RULES, redact_secrets
from scanner.languages import EXTENSION_TO_LANGUAGE, PYTHON_SUFFIXES, SOURCE_SUFFIXES
from scanner.native_python import NativeFinding, scan_python_source

try:
    import tree_sitter_c as tsc
    import tree_sitter_cpp as tscpp
    import tree_sitter_java as tsjava
    import tree_sitter_javascript as tsjs
    from tree_sitter import Language, Parser

    _TS_GRAMMARS = {
        "javascript": tsjs,
        "java": tsjava,
        "c": tsc,
        "cpp": tscpp,
    }
    _TS_AVAILABLE = True
except ImportError:  # pragma: no cover - optional tree-sitter grammars
    Language = None  # type: ignore[assignment,misc]
    Parser = None  # type: ignore[assignment,misc]
    _TS_GRAMMARS = {}
    _TS_AVAILABLE = False

_SQL_RE = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|WITH)\b", re.IGNORECASE)
_HTML_TAG_RE = re.compile(r"<[a-zA-Z][^>]*>")
_UNTRUSTED_GHA_EXPR = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|discussion|pages|head_commit|commits)"
    r"|github\.head_ref|inputs\.",
    re.IGNORECASE,
)

_PARSERS: Dict[str, Any] = {}


def _get_parser(language: str):
    if not _TS_AVAILABLE or language not in _TS_GRAMMARS:
        return None
    if language not in _PARSERS:
        _PARSERS[language] = Parser(Language(_TS_GRAMMARS[language].language()))
    return _PARSERS[language]


def is_workflow_file(path: str | Path) -> bool:
    norm = Path(path).as_posix()
    return ".github/workflows/" in norm and Path(path).suffix.lower() in (".yml", ".yaml")


def supports_path(path: str | Path) -> bool:
    suffix = Path(path).suffix.lower()
    return suffix in EXTENSION_TO_LANGUAGE or is_workflow_file(path)


def _walk_nodes(node) -> Iterable[Any]:
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def _text(source_bytes: bytes, node) -> str:
    return source_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="ignore")


def _line_snippet(lines: List[str], line: int) -> str:
    if 1 <= line <= len(lines):
        return redact_secrets(lines[line - 1])
    return ""


def _call_args(call_node) -> List[Any]:
    for child in call_node.children:
        if child.type in ("arguments", "argument_list"):
            return [
                c for c in child.children
                if c.type not in ("(", ")", ",", ";")
            ]
    return []


def _is_dynamic_ts_expr(node, source_bytes: bytes) -> bool:
    if node.type == "binary_expression":
        return True
    if node.type == "template_string":
        return any(c.type == "template_substitution" for c in node.children)
    if node.type == "call_expression":
        return True
    return node.type == "identifier"


def _is_literal_ts_expr(node) -> bool:
    return node.type in ("string", "string_literal", "number", "number_literal", "null", "true", "false")


def _scan_secrets(path_str: str, source: str, lines: List[str]) -> List[NativeFinding]:
    findings: List[NativeFinding] = []
    for idx, line_text in enumerate(lines, start=1):
        for pattern, _ in STANDALONE_SECRET_RULES:
            if pattern.search(line_text):
                findings.append(
                    NativeFinding(
                        path=path_str,
                        line=idx,
                        cwe="CWE-798",
                        message="Potential hardcoded secret or credential detected",
                        snippet=redact_secrets(line_text),
                        severity="HIGH",
                    )
                )
                break
    return findings


def _scan_github_workflow(path_str: str, source: str, lines: List[str]) -> List[NativeFinding]:
    findings: List[NativeFinding] = []
    has_prt = any(re.match(r"^\s*pull_request_target\s*:", ln) for ln in lines)
    in_run = False
    run_indent = 0
    for idx, line_text in enumerate(lines, start=1):
        stripped = line_text.strip()
        indent = len(line_text) - len(line_text.lstrip(" "))
        if in_run and stripped and indent <= run_indent and not stripped.startswith("-"):
            in_run = False
        if re.match(r"^(?:-\s*)?run\s*:", stripped):
            if _UNTRUSTED_GHA_EXPR.search(stripped):
                findings.append(
                    NativeFinding(
                        path=path_str,
                        line=idx,
                        cwe="CWE-94",
                        message="Untrusted GitHub event expression interpolated in workflow run command",
                        snippet=line_text,
                        severity="HIGH",
                    )
                )
            if stripped.endswith(("|", "|-", ">", ">-")):
                in_run = True
                run_indent = indent
            continue
        if in_run and _UNTRUSTED_GHA_EXPR.search(line_text):
            findings.append(
                NativeFinding(
                    path=path_str,
                    line=idx,
                    cwe="CWE-94",
                    message="Untrusted GitHub event expression interpolated in multiline workflow run script",
                    snippet=line_text,
                    severity="HIGH",
                )
            )
        if has_prt and "github.event.pull_request.head" in line_text and "ref" in line_text:
            findings.append(
                NativeFinding(
                    path=path_str,
                    line=idx,
                    cwe="CWE-284",
                    message="pull_request_target workflow references untrusted PR head ref",
                    snippet=line_text,
                    severity="HIGH",
                )
            )
    return findings


def _scan_javascript(path_str: str, source: str, lines: List[str]) -> List[NativeFinding]:
    parser = _get_parser("javascript")
    if parser is None:
        return []
    source_bytes = source.encode("utf-8")
    tree = parser.parse(source_bytes)
    findings: List[NativeFinding] = []
    sanitized_vars: set[str] = set()

    for node in _walk_nodes(tree.root_node):
        if node.type == "variable_declarator":
            ident = next((c for c in node.children if c.type == "identifier"), None)
            if ident is not None:
                rhs = _text(source_bytes, node)
                if any(tok in rhs for tok in (".replace(", "escape(", "encodeURIComponent(", "DOMPurify.sanitize(")):
                    sanitized_vars.add(_text(source_bytes, ident))
        elif node.type == "assignment_expression":
            left = node.children[0] if node.children else None
            right = node.children[-1] if node.children else None
            if left is not None and right is not None and not _is_literal_ts_expr(right):
                left_txt = _text(source_bytes, left)
                if left_txt.endswith((".innerHTML", ".outerHTML")):
                    line = node.start_point[0] + 1
                    findings.append(NativeFinding(
                        path_str, line, "CWE-79",
                        f"DOM XSS sink assignment to {left_txt}",
                        _line_snippet(lines, line), "HIGH",
                    ))
        elif node.type == "new_expression":
            callee = _text(source_bytes, node.children[1]) if len(node.children) > 1 else ""
            args = _call_args(node)
            if callee == "Function" and args and not _is_literal_ts_expr(args[0]):
                line = node.start_point[0] + 1
                findings.append(NativeFinding(
                    path_str, line, "CWE-95",
                    "Dynamic code execution via new Function()",
                    _line_snippet(lines, line), "HIGH",
                ))
        elif node.type == "call_expression":
            func_node = node.children[0] if node.children else None
            if func_node is None:
                continue
            callee = _text(source_bytes, func_node)
            args = _call_args(node)
            if not args:
                continue
            arg0 = args[0]
            arg0_text = _text(source_bytes, arg0)
            line = node.start_point[0] + 1
            if callee == "eval" and not _is_literal_ts_expr(arg0):
                findings.append(NativeFinding(
                    path_str, line, "CWE-95",
                    "Dynamic code execution via eval()",
                    _line_snippet(lines, line), "HIGH",
                ))
            elif callee in ("exec", "execSync", "child_process.exec", "child_process.execSync") and _is_dynamic_ts_expr(arg0, source_bytes):
                findings.append(NativeFinding(
                    path_str, line, "CWE-78",
                    f"Dynamic shell command passed to {callee}()",
                    _line_snippet(lines, line), "HIGH",
                ))
            elif callee in ("document.write", "document.writeln") and not _is_literal_ts_expr(arg0):
                findings.append(NativeFinding(
                    path_str, line, "CWE-79",
                    f"Potential XSS via {callee}()",
                    _line_snippet(lines, line), "HIGH",
                ))
            elif callee.endswith((".send", ".write")) and (
                arg0.type == "binary_expression" or (arg0.type == "template_string" and _is_dynamic_ts_expr(arg0, source_bytes))
            ):
                if _HTML_TAG_RE.search(arg0_text):
                    idents = {_text(source_bytes, n) for n in _walk_nodes(arg0) if n.type == "identifier"}
                    if not idents or not idents.issubset(sanitized_vars):
                        findings.append(NativeFinding(
                            path_str, line, "CWE-79",
                            f"Potential reflected XSS via unescaped HTML concatenation in {callee}()",
                            _line_snippet(lines, line), "HIGH",
                        ))
            elif callee.endswith((".query", ".execute")) and (
                arg0.type == "binary_expression" or (arg0.type == "template_string" and _is_dynamic_ts_expr(arg0, source_bytes))
            ):
                if _SQL_RE.search(arg0_text):
                    findings.append(NativeFinding(
                        path_str, line, "CWE-89",
                        f"Dynamic SQL passed to {callee}() without bound parameters",
                        _line_snippet(lines, line), "HIGH",
                    ))
    return findings


def _scan_java(path_str: str, source: str, lines: List[str]) -> List[NativeFinding]:
    parser = _get_parser("java")
    if parser is None:
        return []
    source_bytes = source.encode("utf-8")
    tree = parser.parse(source_bytes)
    findings: List[NativeFinding] = []

    for node in _walk_nodes(tree.root_node):
        if node.type != "method_invocation":
            continue
        inv_text = _text(source_bytes, node)
        args = _call_args(node)
        line = node.start_point[0] + 1
        if ".exec(" in inv_text and "Runtime" in inv_text and args:
            if args[0].type == "binary_expression" or not _is_literal_ts_expr(args[0]):
                findings.append(NativeFinding(
                    path_str, line, "CWE-78",
                    "Dynamic command execution via Runtime.exec()",
                    _line_snippet(lines, line), "HIGH",
                ))
        elif any(m in inv_text for m in (".executeQuery(", ".executeUpdate(", ".execute(")) and args:
            if args[0].type == "binary_expression" and _SQL_RE.search(_text(source_bytes, args[0])):
                findings.append(NativeFinding(
                    path_str, line, "CWE-89",
                    "Dynamic SQL concatenation passed to JDBC Statement",
                    _line_snippet(lines, line), "HIGH",
                ))
        elif inv_text.endswith(".readObject()"):
            findings.append(NativeFinding(
                path_str, line, "CWE-502",
                "Potential insecure Java deserialization via ObjectInputStream.readObject()",
                _line_snippet(lines, line), "HIGH",
            ))
    return findings


def _scan_c_cpp(path_str: str, source: str, lines: List[str], language: str) -> List[NativeFinding]:
    parser = _get_parser(language)
    if parser is None:
        return []
    source_bytes = source.encode("utf-8")
    tree = parser.parse(source_bytes)
    findings: List[NativeFinding] = []

    for node in _walk_nodes(tree.root_node):
        if node.type != "call_expression":
            continue
        func_node = node.children[0] if node.children else None
        if func_node is None:
            continue
        callee = _text(source_bytes, func_node)
        args = _call_args(node)
        line = node.start_point[0] + 1
        if callee in ("gets", "strcpy", "strcat", "sprintf"):
            findings.append(NativeFinding(
                path_str, line, "CWE-120",
                f"Unbounded buffer operation via {callee}()",
                _line_snippet(lines, line), "HIGH",
            ))
        elif callee in ("system", "popen") and args and not _is_literal_ts_expr(args[0]):
            findings.append(NativeFinding(
                path_str, line, "CWE-78",
                f"Dynamic shell command execution via {callee}()",
                _line_snippet(lines, line), "HIGH",
            ))
        elif callee == "printf" and len(args) == 1 and not _is_literal_ts_expr(args[0]):
            findings.append(NativeFinding(
                path_str, line, "CWE-134",
                "Non-literal format string passed to printf()",
                _line_snippet(lines, line), "HIGH",
            ))
        elif callee == "fprintf" and len(args) == 2 and not _is_literal_ts_expr(args[1]):
            findings.append(NativeFinding(
                path_str, line, "CWE-134",
                "Non-literal format string passed to fprintf()",
                _line_snippet(lines, line), "HIGH",
            ))
    return findings


def scan_source(
    path: str | Path,
    source: str,
    *,
    python_tree: Optional[ast.AST] = None,
) -> List[NativeFinding]:
    """Scan in-memory source code across supported languages, secrets, and workflows."""
    path_str = str(path)
    lines = source.splitlines()
    suffix = Path(path).suffix.lower()
    findings: List[NativeFinding] = []

    if suffix in PYTHON_SUFFIXES:
        findings.extend(scan_python_source(path_str, source, tree=python_tree))
    elif EXTENSION_TO_LANGUAGE.get(suffix) == "javascript":
        findings.extend(_scan_javascript(path_str, source, lines))
    elif EXTENSION_TO_LANGUAGE.get(suffix) == "java":
        findings.extend(_scan_java(path_str, source, lines))
    elif EXTENSION_TO_LANGUAGE.get(suffix) in ("c", "cpp"):
        findings.extend(_scan_c_cpp(path_str, source, lines, EXTENSION_TO_LANGUAGE[suffix]))
    elif is_workflow_file(path_str):
        findings.extend(_scan_github_workflow(path_str, source, lines))

    findings.extend(_scan_secrets(path_str, source, lines))

    deduped: List[NativeFinding] = []
    seen = set()
    for f in findings:
        key = (f.path, f.line, f.cwe, f.message)
        if key not in seen:
            seen.add(key)
            deduped.append(f)
    return deduped


def scan_diff_hunks(diff_text: str) -> List[NativeFinding]:
    """Run deterministic SAST checks over added lines in a unified diff."""
    if not diff_text:
        return []
    files_added: Dict[str, List[Tuple[int, str]]] = {}
    current_path = ""
    new_line = 0
    for raw_line in diff_text.splitlines():
        if raw_line.startswith("+++ b/"):
            current_path = raw_line[6:].strip()
        elif raw_line.startswith("@@"):
            m = re.search(r"\+(\d+)", raw_line)
            if m:
                new_line = int(m.group(1))
        elif raw_line.startswith("+") and not raw_line.startswith("+++"):
            if current_path:
                files_added.setdefault(current_path, []).append((new_line, raw_line[1:]))
            new_line += 1
        elif raw_line.startswith("-") and not raw_line.startswith("---"):
            continue
        else:
            new_line += 1

    findings: List[NativeFinding] = []
    for rel_path, numbered_lines in files_added.items():
        if not supports_path(rel_path):
            continue
        # Preserve original line numbers by padding earlier lines so findings report true diff line numbers
        max_line = max(ln for ln, _ in numbered_lines)
        padded = [""] * max_line
        for ln, text in numbered_lines:
            if 1 <= ln <= max_line:
                padded[ln - 1] = text
        snippet_source = "\n".join(padded)
        try:
            detected = scan_source(rel_path, snippet_source)
        except SyntaxError:
            # Partial diff hunk may not parse as full file; check secrets/workflows line-by-line
            detected = _scan_secrets(rel_path, snippet_source, padded)
        added_line_set = {ln for ln, _ in numbered_lines}
        findings.extend(f for f in detected if f.line in added_line_set)
    return findings


def scan_repository(
    target: str,
    *,
    python_only: bool = False,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any], List[str]]:
    """Scan a repository or file across all supported languages and workflows."""
    if python_only:
        from scanner.native_python import scan_python
        return scan_python(target)

    root = Path(target).resolve()
    excluded = {".git", ".venv", "venv", "__pycache__", "node_modules"}
    supported_files: List[Path] = []
    unsupported_files: List[Path] = []

    def walk_files():
        if root.is_file():
            yield root
            return
        for base, dirs, names in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in excluded)
            for name in sorted(names):
                yield Path(base) / name

    for path in walk_files():
        if path.is_symlink() or not path.is_file():
            continue
        suffix = path.suffix.lower()
        if supports_path(path):
            supported_files.append(path)
        elif suffix in SOURCE_SUFFIXES:
            unsupported_files.append(path)

    warnings: List[str] = []
    findings: List[Dict[str, Any]] = []
    scanned = 0
    skipped = 0
    languages_scanned: set[str] = set()

    for path in supported_files:
        try:
            if path.stat().st_size > MAX_REPO_FILE_BYTES:
                raise ValueError(f"file exceeds {MAX_REPO_FILE_BYTES} bytes")
            source = path.read_text(encoding="utf-8", errors="strict")
            file_findings = scan_source(path, source)
        except (OSError, UnicodeDecodeError, SyntaxError, ValueError) as exc:
            skipped += 1
            warnings.append(f"Skipped {path}: {exc}")
            continue
        scanned += 1
        lang = EXTENSION_TO_LANGUAGE.get(path.suffix.lower()) or ("github-actions" if is_workflow_file(path) else "unknown")
        languages_scanned.add(lang)
        findings.extend(f.to_legacy_dict() for f in file_findings)

    coverage = {
        "files_found": len(supported_files),
        "files_scanned": scanned,
        "files_skipped": skipped,
        "languages_scanned": sorted(languages_scanned),
        "unsupported_source_files": len(unsupported_files),
        "unsupported_languages": sorted({p.suffix.lower().lstrip(".") for p in unsupported_files}),
    }
    if unsupported_files:
        warnings.append(
            f"Scanner skipped {len(unsupported_files)} unsupported source file(s) "
            f"({', '.join(coverage['unsupported_languages'])})."
        )
    return findings, coverage, warnings


__all__ = [
    "is_workflow_file",
    "supports_path",
    "scan_source",
    "scan_diff_hunks",
    "scan_repository",
]
