# crag/indexing/tree_sitter_extractor.py - AST-aware code extraction
#
# Parses source files with tree-sitter and extracts:
#   - code_units (functions, classes, methods, import blocks, docs, tests, file-level)
#   - symbols (with qualified names and scope)
#   - imports (dependency edges)
#   - calls (caller/callee edges with unit references)
#
# All extraction is read-only static analysis. No repository code is executed.

import hashlib
import os
from pathlib import Path
from typing import Dict, List, Optional, Tuple

try:
    from tree_sitter import Language, Parser
    import tree_sitter_python as tspython
    import tree_sitter_javascript as tsjs
    import tree_sitter_java as tsjava
    import tree_sitter_c as tsc
    import tree_sitter_cpp as tscpp

    TREE_SITTER_AVAILABLE = True
    TREE_SITTER_IMPORT_ERROR: Optional[str] = None
except ImportError as exc:
    Language = None  # type: ignore[assignment,misc]
    Parser = None  # type: ignore[assignment,misc]
    TREE_SITTER_AVAILABLE = False
    TREE_SITTER_IMPORT_ERROR = str(exc)

# Language extensions mapping
EXTENSION_TO_LANG: Dict[str, str] = {
    ".py": "python",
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

# Supported languages for tree-sitter (populated only when tree-sitter is installed)
TREE_SITTER_LANGS: Dict[str, Tuple] = (
    {
        "python": (tspython, "python"),
        "javascript": (tsjs, "javascript"),
        "java": (tsjava, "java"),
        "c": (tsc, "c"),
        "cpp": (tscpp, "cpp"),
    }
    if TREE_SITTER_AVAILABLE
    else {}
)


class TreeSitterExtractor:
    """AST-aware extractor for code units, symbols, imports, and calls."""

    def __init__(self):
        self.parsers: Dict[str, "Parser"] = {}
        self.available = False
        self.unavailable_reason: Optional[str] = None
        self._init_parsers()

    def _init_parsers(self):
        if not TREE_SITTER_AVAILABLE:
            self.unavailable_reason = (
                "Tree-sitter parsers are unavailable "
                f"({TREE_SITTER_IMPORT_ERROR or 'missing tree_sitter packages'}). "
                "Install tree-sitter and language grammars to enable AST extraction."
            )
            return
        try:
            from tree_sitter import Language, Parser
            for lang_key, (module, lang_name) in TREE_SITTER_LANGS.items():
                self.parsers[lang_key] = Parser(Language(module.language()))
            self.available = True
        except Exception:
            self.available = False

    def get_language(self, file_path: str) -> Optional[str]:
        ext = Path(file_path).suffix.lower()
        return EXTENSION_TO_LANG.get(ext)

    def parse(self, source_code: str, language: str):
        """Parse source code and return the tree-sitter tree."""
        if not self.available or language not in self.parsers:
            return None
        parser = self.parsers[language]
        return parser.parse(source_code.encode("utf-8"))

    def _node_text(self, source_bytes: bytes, node) -> str:
        return source_bytes[node.start_byte:node.end_byte].decode(
            "utf-8", errors="ignore"
        )

    def _sha256(self, text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    def extract_from_file(
        self,
        file_path: str,
        content: str,
        language: str,
    ) -> Dict:
        """Extract all AST information from a single file.

        Returns a dict with keys:
          - units: list of code unit dicts
          - symbols: list of symbol dicts
          - imports: list of import dicts
          - calls: list of call dicts
        """
        source_bytes = content.encode("utf-8")
        file_hash = self._sha256(content)
        tree = self.parse(content, language)

        units: List[Dict] = []
        symbols: List[Dict] = []
        imports: List[Dict] = []
        calls: List[Dict] = []

        if tree is None:
            # Fallback: treat whole file as one unit
            units.append({
                "unit_type": "file",
                "name": Path(file_path).name,
                "qualified_name": file_path,
                "scope": None,
                "start_line": 1,
                "end_line": content.count("\n") + 1,
                "content": content,
                "content_hash": self._sha256(content),
                "ast_type": "file",
                "parent_unit_id": None,
            })
            return {"units": units, "symbols": symbols, "imports": imports, "calls": calls}

        root = tree.root_node

        # Extract based on language
        if language == "python":
            self._extract_python(
                root, source_bytes, file_path, units, symbols, imports, calls
            )
        elif language in ("javascript",):
            self._extract_javascript(
                root, source_bytes, file_path, units, symbols, imports, calls
            )
        else:
            # Generic extraction for java, c, cpp
            self._extract_generic(
                root, source_bytes, file_path, units, symbols, imports, calls
            )

        return {
            "units": units,
            "symbols": symbols,
            "imports": imports,
            "calls": calls,
        }

    # ------------------------------------------------------------------
    # Python extraction
    # ------------------------------------------------------------------
    def _extract_python(
        self, node, source_bytes, file_path, units, symbols, imports, calls
    ):
        """Extract Python-specific AST nodes."""
        # Walk top-level definitions
        for child in node.children:
            if child.type in ("function_definition", "async_function_definition"):
                self._add_function_unit(
                    child, source_bytes, file_path, units, symbols, calls, "function"
                )
            elif child.type == "class_definition":
                self._add_class_unit(
                    child, source_bytes, file_path, units, symbols, calls
                )
            elif child.type == "import_from" or child.type == "import_statement":
                self._add_python_import(child, source_bytes, file_path, imports)
            elif child.type == "expression_statement":
                # Check for assignment at module level (e.g., x = ...)
                pass

        # File-level unit
        content = self._node_text(source_bytes, node)
        units.append({
            "unit_type": "file",
            "name": Path(file_path).name,
            "qualified_name": file_path,
            "scope": None,
            "start_line": 1,
            "end_line": node.end_point[0] + 1,
            "content": content,
            "content_hash": self._sha256(content),
            "ast_type": "module",
            "parent_unit_id": None,
        })

    def _add_function_unit(
        self, node, source_bytes, file_path, units, symbols, calls, func_type
    ):
        name_node = None
        for child in node.children:
            if child.type == "identifier":
                name_node = child
                break
        func_name = (
            self._node_text(source_bytes, name_node) if name_node else "unknown"
        )
        content = self._node_text(source_bytes, node)
        unit = {
            "unit_type": "function",
            "name": func_name,
            "qualified_name": f"{file_path}::{func_name}",
            "scope": None,
            "start_line": node.start_point[0] + 1,
            "end_line": node.end_point[0] + 1,
            "content": content,
            "content_hash": self._sha256(content),
            "ast_type": node.type,
            "parent_unit_id": None,
        }
        units.append(unit)

        symbol = {
            "symbol_name": func_name,
            "qualified_name": unit["qualified_name"],
            "symbol_type": "function",
            "language": "python",
            "scope": None,
            "defined_in": file_path,
            "defined_line": node.start_point[0] + 1,
        }
        symbols.append(symbol)

        # Extract call sites within this function
        self._extract_calls_in_node(
            node, source_bytes, file_path, func_name, calls
        )

    def _add_class_unit(
        self, node, source_bytes, file_path, units, symbols, calls
    ):
        name_node = None
        for child in node.children:
            if child.type == "identifier":
                name_node = child
                break
        class_name = (
            self._node_text(source_bytes, name_node) if name_node else "unknown"
        )
        content = self._node_text(source_bytes, node)
        unit = {
            "unit_type": "class",
            "name": class_name,
            "qualified_name": f"{file_path}::{class_name}",
            "scope": None,
            "start_line": node.start_point[0] + 1,
            "end_line": node.end_point[0] + 1,
            "content": content,
            "content_hash": self._sha256(content),
            "ast_type": node.type,
            "parent_unit_id": None,
        }
        units.append(unit)

        symbol = {
            "symbol_name": class_name,
            "qualified_name": unit["qualified_name"],
            "symbol_type": "class",
            "language": "python",
            "scope": None,
            "defined_in": file_path,
            "defined_line": node.start_point[0] + 1,
        }
        symbols.append(symbol)

        # Extract methods inside class
        for child in node.children:
            if child.type in ("function_definition", "async_function_definition"):
                self._add_function_unit(
                    child, source_bytes, file_path, units, symbols, calls, "method"
                )

    def _add_python_import(
        self, node, source_bytes, file_path, imports
    ):
        content = self._node_text(source_bytes, node)
        imported_module = ""
        imported_names = []

        for child in node.children:
            if child.type == "dotted_name":
                imported_module = self._node_text(source_bytes, child)
            elif child.type == "import_list":
                for name_child in child.children:
                    if name_child.type == "identifier":
                        imported_names.append(
                            self._node_text(source_bytes, name_child)
                        )

        imports.append({
            "source_file": file_path,
            "imported_module": imported_module,
            "imported_names": imported_names,
            "line": node.start_point[0] + 1,
            "content": content,
        })

    def _extract_calls_in_node(
        self, node, source_bytes, file_path, caller_name, calls
    ):
        """Find call_expression nodes within a function body."""
        for child in node.children:
            if child.type == "call":
                func_node = None
                for c in child.children:
                    if c.type in ("identifier", "attribute"):
                        func_node = c
                        break
                callee = (
                    self._node_text(source_bytes, func_node)
                    if func_node
                    else "unknown"
                )
                calls.append({
                    "caller_file": file_path,
                    "caller_unit": caller_name,
                    "callee_name": callee,
                    "callee_file": None,
                    "line": child.start_point[0] + 1,
                })
            # Recurse into nested blocks
            self._extract_calls_in_node(
                child, source_bytes, file_path, caller_name, calls
            )

    # ------------------------------------------------------------------
    # JavaScript extraction (simplified)
    # ------------------------------------------------------------------
    def _extract_javascript(
        self, node, source_bytes, file_path, units, symbols, imports, calls
    ):
        for child in node.children:
            if child.type in ("function_declaration", "generator_function_declaration"):
                self._add_js_function(child, source_bytes, file_path, units, symbols, calls)
            elif child.type == "class_declaration":
                self._add_js_class(child, source_bytes, file_path, units, symbols, calls)
            elif child.type == "import_statement":
                self._add_js_import(child, source_bytes, file_path, imports)
            elif child.type == "export_statement":
                pass

        content = self._node_text(source_bytes, node)
        units.append({
            "unit_type": "file",
            "name": Path(file_path).name,
            "qualified_name": file_path,
            "scope": None,
            "start_line": 1,
            "end_line": node.end_point[0] + 1,
            "content": content,
            "content_hash": self._sha256(content),
            "ast_type": "program",
            "parent_unit_id": None,
        })

    def _add_js_function(
        self, node, source_bytes, file_path, units, symbols, calls
    ):
        name_node = None
        for child in node.children:
            if child.type == "identifier":
                name_node = child
                break
        func_name = (
            self._node_text(source_bytes, name_node) if name_node else "unknown"
        )
        content = self._node_text(source_bytes, node)
        unit = {
            "unit_type": "function",
            "name": func_name,
            "qualified_name": f"{file_path}::{func_name}",
            "scope": None,
            "start_line": node.start_point[0] + 1,
            "end_line": node.end_point[0] + 1,
            "content": content,
            "content_hash": self._sha256(content),
            "ast_type": node.type,
            "parent_unit_id": None,
        }
        units.append(unit)
        symbols.append({
            "symbol_name": func_name,
            "qualified_name": unit["qualified_name"],
            "symbol_type": "function",
            "language": "javascript",
            "scope": None,
            "defined_in": file_path,
            "defined_line": node.start_point[0] + 1,
        })
        self._extract_calls_in_node(
            node, source_bytes, file_path, func_name, calls
        )

    def _add_js_class(
        self, node, source_bytes, file_path, units, symbols, calls
    ):
        name_node = None
        for child in node.children:
            if child.type == "identifier":
                name_node = child
                break
        class_name = (
            self._node_text(source_bytes, name_node) if name_node else "unknown"
        )
        content = self._node_text(source_bytes, node)
        unit = {
            "unit_type": "class",
            "name": class_name,
            "qualified_name": f"{file_path}::{class_name}",
            "scope": None,
            "start_line": node.start_point[0] + 1,
            "end_line": node.end_point[0] + 1,
            "content": content,
            "content_hash": self._sha256(content),
            "ast_type": node.type,
            "parent_unit_id": None,
        }
        units.append(unit)
        symbols.append({
            "symbol_name": class_name,
            "qualified_name": unit["qualified_name"],
            "symbol_type": "class",
            "language": "javascript",
            "scope": None,
            "defined_in": file_path,
            "defined_line": node.start_point[0] + 1,
        })

    def _add_js_import(self, node, source_bytes, file_path, imports):
        content = self._node_text(source_bytes, node)
        imported_module = ""
        for child in node.children:
            if child.type in ("string_literal", "import_clause"):
                # The module is typically in a string_literal at end
                pass
        imports.append({
            "source_file": file_path,
            "imported_module": imported_module,
            "imported_names": [],
            "line": node.start_point[0] + 1,
            "content": content,
        })

    # ------------------------------------------------------------------
    # Generic extraction (Java, C, C++)
    # ------------------------------------------------------------------
    def _extract_generic(
        self, node, source_bytes, file_path, units, symbols, imports, calls
    ):
        """Best-effort extraction for Java, C, C++."""
        for child in node.children:
            if child.type in ("method_declaration", "constructor_declaration"):
                self._add_generic_function(
                    child, source_bytes, file_path, units, symbols, calls
                )
            elif child.type == "class_declaration":
                self._add_generic_class(
                    child, source_bytes, file_path, units, symbols, calls
                )
            elif child.type in ("import_declaration", "preproc_include"):
                self._add_generic_import(
                    child, source_bytes, file_path, imports
                )

        content = self._node_text(source_bytes, node)
        units.append({
            "unit_type": "file",
            "name": Path(file_path).name,
            "qualified_name": file_path,
            "scope": None,
            "start_line": 1,
            "end_line": node.end_point[0] + 1,
            "content": content,
            "content_hash": self._sha256(content),
            "ast_type": "translation_unit",
            "parent_unit_id": None,
        })

    def _add_generic_function(
        self, node, source_bytes, file_path, units, symbols, calls
    ):
        name_node = None
        for child in node.children:
            if child.type == "identifier":
                name_node = child
                break
        func_name = (
            self._node_text(source_bytes, name_node) if name_node else "unknown"
        )
        content = self._node_text(source_bytes, node)
        unit = {
            "unit_type": "function",
            "name": func_name,
            "qualified_name": f"{file_path}::{func_name}",
            "scope": None,
            "start_line": node.start_point[0] + 1,
            "end_line": node.end_point[0] + 1,
            "content": content,
            "content_hash": self._sha256(content),
            "ast_type": node.type,
            "parent_unit_id": None,
        }
        units.append(unit)
        symbols.append({
            "symbol_name": func_name,
            "qualified_name": unit["qualified_name"],
            "symbol_type": "function",
            "language": "generic",
            "scope": None,
            "defined_in": file_path,
            "defined_line": node.start_point[0] + 1,
        })

    def _add_generic_class(
        self, node, source_bytes, file_path, units, symbols, calls
    ):
        name_node = None
        for child in node.children:
            if child.type == "identifier":
                name_node = child
                break
        class_name = (
            self._node_text(source_bytes, name_node) if name_node else "unknown"
        )
        content = self._node_text(source_bytes, node)
        unit = {
            "unit_type": "class",
            "name": class_name,
            "qualified_name": f"{file_path}::{class_name}",
            "scope": None,
            "start_line": node.start_point[0] + 1,
            "end_line": node.end_point[0] + 1,
            "content": content,
            "content_hash": self._sha256(content),
            "ast_type": node.type,
            "parent_unit_id": None,
        }
        units.append(unit)
        symbols.append({
            "symbol_name": class_name,
            "qualified_name": unit["qualified_name"],
            "symbol_type": "class",
            "language": "generic",
            "scope": None,
            "defined_in": file_path,
            "defined_line": node.start_point[0] + 1,
        })

    def _add_generic_import(
        self, node, source_bytes, file_path, imports
    ):
        content = self._node_text(source_bytes, node)
        imports.append({
            "source_file": file_path,
            "imported_module": "",
            "imported_names": [],
            "line": node.start_point[0] + 1,
            "content": content,
        })


__all__ = ["TreeSitterExtractor", "EXTENSION_TO_LANG"]
