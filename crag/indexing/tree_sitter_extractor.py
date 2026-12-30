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

from scanner.languages import EXTENSION_TO_LANGUAGE as EXTENSION_TO_LANG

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
        for child in node.children:
            self._visit_python_top_node(
                child, source_bytes, file_path, units, symbols, imports, calls
            )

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

    def _visit_python_top_node(
        self,
        node,
        source_bytes,
        file_path,
        units,
        symbols,
        imports,
        calls,
        *,
        span_node=None,
    ):
        outer = span_node or node
        if node.type == "decorated_definition":
            for child in node.children:
                if child.type in ("function_definition", "async_function_definition", "class_definition"):
                    self._visit_python_top_node(
                        child, source_bytes, file_path, units, symbols, imports, calls, span_node=node
                    )
        elif node.type in ("function_definition", "async_function_definition"):
            self._add_function_unit(
                node, source_bytes, file_path, units, symbols, calls, "function", span_node=outer
            )
        elif node.type == "class_definition":
            self._add_class_unit(
                node, source_bytes, file_path, units, symbols, calls, span_node=outer
            )
        elif node.type in ("import_from", "import_from_statement", "import_statement"):
            self._add_python_import(node, source_bytes, file_path, imports)

    def _add_function_unit(
        self,
        node,
        source_bytes,
        file_path,
        units,
        symbols,
        calls,
        func_type,
        *,
        scope: Optional[str] = None,
        span_node=None,
    ):
        outer = span_node or node
        name_node = None
        for child in node.children:
            if child.type == "identifier":
                name_node = child
                break
        func_name = (
            self._node_text(source_bytes, name_node) if name_node else "unknown"
        )
        qualified_name = (
            f"{file_path}::{scope}.{func_name}" if scope else f"{file_path}::{func_name}"
        )
        content = self._node_text(source_bytes, outer)
        unit = {
            "unit_type": func_type,
            "name": func_name,
            "qualified_name": qualified_name,
            "scope": scope,
            "start_line": outer.start_point[0] + 1,
            "end_line": outer.end_point[0] + 1,
            "content": content,
            "content_hash": self._sha256(content),
            "ast_type": node.type,
            "parent_unit_id": None,
        }
        units.append(unit)

        symbol = {
            "symbol_name": func_name,
            "qualified_name": qualified_name,
            "symbol_type": func_type,
            "language": "python",
            "scope": scope,
            "defined_in": file_path,
            "defined_line": outer.start_point[0] + 1,
        }
        symbols.append(symbol)

        self._extract_calls_in_node(
            node, source_bytes, file_path, qualified_name, calls
        )

    def _add_class_unit(
        self, node, source_bytes, file_path, units, symbols, calls, *, span_node=None
    ):
        outer = span_node or node
        name_node = None
        body_node = None
        for child in node.children:
            if child.type == "identifier" and name_node is None:
                name_node = child
            elif child.type == "block":
                body_node = child
        class_name = (
            self._node_text(source_bytes, name_node) if name_node else "unknown"
        )
        content = self._node_text(source_bytes, outer)
        unit = {
            "unit_type": "class",
            "name": class_name,
            "qualified_name": f"{file_path}::{class_name}",
            "scope": None,
            "start_line": outer.start_point[0] + 1,
            "end_line": outer.end_point[0] + 1,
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
            "defined_line": outer.start_point[0] + 1,
        }
        symbols.append(symbol)

        # Extract methods inside class body (including @decorated methods)
        body_children = body_node.children if body_node is not None else node.children
        for child in body_children:
            if child.type in ("function_definition", "async_function_definition"):
                self._add_function_unit(
                    child, source_bytes, file_path, units, symbols, calls, "method", scope=class_name
                )
            elif child.type == "decorated_definition":
                for inner in child.children:
                    if inner.type in ("function_definition", "async_function_definition"):
                        self._add_function_unit(
                            inner,
                            source_bytes,
                            file_path,
                            units,
                            symbols,
                            calls,
                            "method",
                            scope=class_name,
                            span_node=child,
                        )

    def _add_python_import(
        self, node, source_bytes, file_path, imports
    ):
        content = self._node_text(source_bytes, node)
        imported_module = ""
        imported_names = []

        if node.type in ("import_from", "import_from_statement"):
            seen_import_kw = False
            for child in node.children:
                if child.type == "import":
                    seen_import_kw = True
                elif not seen_import_kw and child.type in ("dotted_name", "relative_import"):
                    imported_module = self._node_text(source_bytes, child)
                elif seen_import_kw:
                    if child.type in ("dotted_name", "identifier"):
                        imported_names.append(self._node_text(source_bytes, child))
                    elif child.type == "aliased_import":
                        for sub in child.children:
                            if sub.type in ("dotted_name", "identifier"):
                                imported_names.append(self._node_text(source_bytes, sub))
                                break
                    elif child.type == "import_list":
                        for name_child in child.children:
                            if name_child.type in ("identifier", "dotted_name"):
                                imported_names.append(self._node_text(source_bytes, name_child))
        else:
            for child in node.children:
                if child.type == "dotted_name":
                    mod = self._node_text(source_bytes, child)
                    if not imported_module:
                        imported_module = mod
                    imported_names.append(mod)
                elif child.type == "aliased_import":
                    for sub in child.children:
                        if sub.type == "dotted_name":
                            mod = self._node_text(source_bytes, sub)
                            if not imported_module:
                                imported_module = mod
                            imported_names.append(mod)
                            break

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
        """Find call expressions within a function or method body."""
        for child in node.children:
            if child.type in ("call", "call_expression", "method_invocation"):
                callee = self._extract_callee_name(child, source_bytes)
                calls.append({
                    "caller_file": file_path,
                    "caller_unit": caller_name,
                    "callee_name": callee,
                    "callee_file": None,
                    "line": child.start_point[0] + 1,
                })
            self._extract_calls_in_node(
                child, source_bytes, file_path, caller_name, calls
            )

    def _extract_callee_name(self, call_node, source_bytes: bytes) -> str:
        if call_node.type == "method_invocation":
            parts = []
            for c in call_node.children:
                if c.type in ("identifier", "field_access"):
                    parts.append(self._node_text(source_bytes, c))
                elif c.type == "argument_list":
                    break
            return ".".join(parts) if parts else "unknown"
        for c in call_node.children:
            if c.type in ("identifier", "attribute", "member_expression", "field_expression", "scoped_identifier"):
                return self._node_text(source_bytes, c)
        return "unknown"

    # ------------------------------------------------------------------
    # JavaScript extraction
    # ------------------------------------------------------------------
    def _extract_javascript(
        self, node, source_bytes, file_path, units, symbols, imports, calls
    ):
        for child in node.children:
            self._visit_js_node(child, source_bytes, file_path, units, symbols, imports, calls)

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

    def _visit_js_node(
        self, node, source_bytes, file_path, units, symbols, imports, calls, *, span_node=None
    ):
        outer = span_node or node
        if node.type in ("function_declaration", "generator_function_declaration"):
            self._add_js_function(node, source_bytes, file_path, units, symbols, calls, span_node=outer)
        elif node.type == "class_declaration":
            self._add_js_class(node, source_bytes, file_path, units, symbols, calls, span_node=outer)
        elif node.type == "import_statement":
            self._add_js_import(node, source_bytes, file_path, imports)
        elif node.type in ("lexical_declaration", "variable_declaration"):
            for decl in node.children:
                if decl.type == "variable_declarator":
                    name_node = None
                    fn_node = None
                    for sub in decl.children:
                        if sub.type == "identifier" and name_node is None:
                            name_node = sub
                        elif sub.type in ("arrow_function", "function_expression", "function"):
                            fn_node = sub
                    if name_node is not None and fn_node is not None:
                        func_name = self._node_text(source_bytes, name_node)
                        self._add_js_named_function(
                            fn_node, func_name, source_bytes, file_path, units, symbols, calls, span_node=outer
                        )
        elif node.type == "export_statement":
            for child in node.children:
                if child.type in (
                    "function_declaration",
                    "generator_function_declaration",
                    "class_declaration",
                    "lexical_declaration",
                    "variable_declaration",
                ):
                    self._visit_js_node(
                        child, source_bytes, file_path, units, symbols, imports, calls, span_node=node
                    )

    def _add_js_named_function(
        self,
        node,
        func_name: str,
        source_bytes,
        file_path,
        units,
        symbols,
        calls,
        *,
        unit_type: str = "function",
        scope: Optional[str] = None,
        span_node=None,
    ):
        outer = span_node or node
        qualified_name = (
            f"{file_path}::{scope}.{func_name}" if scope else f"{file_path}::{func_name}"
        )
        content = self._node_text(source_bytes, outer)
        unit = {
            "unit_type": unit_type,
            "name": func_name,
            "qualified_name": qualified_name,
            "scope": scope,
            "start_line": outer.start_point[0] + 1,
            "end_line": outer.end_point[0] + 1,
            "content": content,
            "content_hash": self._sha256(content),
            "ast_type": node.type,
            "parent_unit_id": None,
        }
        units.append(unit)
        symbols.append({
            "symbol_name": func_name,
            "qualified_name": qualified_name,
            "symbol_type": unit_type,
            "language": "javascript",
            "scope": scope,
            "defined_in": file_path,
            "defined_line": outer.start_point[0] + 1,
        })
        self._extract_calls_in_node(
            node, source_bytes, file_path, qualified_name, calls
        )

    def _add_js_function(
        self, node, source_bytes, file_path, units, symbols, calls, *, span_node=None
    ):
        name_node = None
        for child in node.children:
            if child.type == "identifier":
                name_node = child
                break
        func_name = (
            self._node_text(source_bytes, name_node) if name_node else "unknown"
        )
        self._add_js_named_function(
            node, func_name, source_bytes, file_path, units, symbols, calls, span_node=span_node
        )

    def _add_js_class(
        self, node, source_bytes, file_path, units, symbols, calls, *, span_node=None
    ):
        outer = span_node or node
        name_node = None
        body_node = None
        for child in node.children:
            if child.type == "identifier" and name_node is None:
                name_node = child
            elif child.type == "class_body":
                body_node = child
        class_name = (
            self._node_text(source_bytes, name_node) if name_node else "unknown"
        )
        content = self._node_text(source_bytes, outer)
        unit = {
            "unit_type": "class",
            "name": class_name,
            "qualified_name": f"{file_path}::{class_name}",
            "scope": None,
            "start_line": outer.start_point[0] + 1,
            "end_line": outer.end_point[0] + 1,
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
            "defined_line": outer.start_point[0] + 1,
        })
        if body_node is not None:
            for child in body_node.children:
                if child.type == "method_definition":
                    prop = next(
                        (c for c in child.children if c.type in ("property_identifier", "identifier")),
                        None,
                    )
                    method_name = self._node_text(source_bytes, prop) if prop else "unknown"
                    self._add_js_named_function(
                        child,
                        method_name,
                        source_bytes,
                        file_path,
                        units,
                        symbols,
                        calls,
                        unit_type="method",
                        scope=class_name,
                    )

    def _add_js_import(self, node, source_bytes, file_path, imports):
        content = self._node_text(source_bytes, node)
        imported_module = ""
        imported_names = []
        for child in node.children:
            if child.type in ("string", "string_literal"):
                imported_module = self._node_text(source_bytes, child).strip("\"'`")
            elif child.type == "import_clause":
                for sub in child.children:
                    if sub.type == "identifier":
                        imported_names.append(self._node_text(source_bytes, sub))
                    elif sub.type == "named_imports":
                        for spec in sub.children:
                            if spec.type == "import_specifier":
                                ident = next((x for x in spec.children if x.type == "identifier"), None)
                                if ident is not None:
                                    imported_names.append(self._node_text(source_bytes, ident))
        imports.append({
            "source_file": file_path,
            "imported_module": imported_module,
            "imported_names": imported_names,
            "line": node.start_point[0] + 1,
            "content": content,
        })

    # ------------------------------------------------------------------
    # Generic extraction (Java, C, C++)
    # ------------------------------------------------------------------
    def _extract_generic(
        self, node, source_bytes, file_path, units, symbols, imports, calls
    ):
        """AST extraction for Java, C, and C++."""
        lang = self.get_language(file_path) or "generic"
        for child in node.children:
            if child.type in ("function_definition", "method_declaration", "constructor_declaration"):
                self._add_generic_function(
                    child, source_bytes, file_path, units, symbols, calls, language=lang
                )
            elif child.type in ("class_declaration", "class_specifier", "struct_specifier"):
                self._add_generic_class(
                    child, source_bytes, file_path, units, symbols, calls, language=lang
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

    def _find_generic_func_name(self, node, source_bytes: bytes) -> str:
        for child in node.children:
            if child.type in ("identifier", "field_identifier"):
                return self._node_text(source_bytes, child)
            if child.type in ("function_declarator", "pointer_declarator", "reference_declarator"):
                found = self._find_generic_func_name(child, source_bytes)
                if found != "unknown":
                    return found
        return "unknown"

    def _add_generic_function(
        self,
        node,
        source_bytes,
        file_path,
        units,
        symbols,
        calls,
        *,
        language: str = "generic",
        unit_type: str = "function",
        scope: Optional[str] = None,
    ):
        func_name = self._find_generic_func_name(node, source_bytes)
        qualified_name = (
            f"{file_path}::{scope}.{func_name}" if scope else f"{file_path}::{func_name}"
        )
        content = self._node_text(source_bytes, node)
        unit = {
            "unit_type": unit_type,
            "name": func_name,
            "qualified_name": qualified_name,
            "scope": scope,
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
            "qualified_name": qualified_name,
            "symbol_type": unit_type,
            "language": language,
            "scope": scope,
            "defined_in": file_path,
            "defined_line": node.start_point[0] + 1,
        })
        self._extract_calls_in_node(
            node, source_bytes, file_path, qualified_name, calls
        )

    def _add_generic_class(
        self,
        node,
        source_bytes,
        file_path,
        units,
        symbols,
        calls,
        *,
        language: str = "generic",
    ):
        name_node = None
        body_node = None
        for child in node.children:
            if child.type in ("identifier", "type_identifier") and name_node is None:
                name_node = child
            elif child.type in ("class_body", "field_declaration_list"):
                body_node = child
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
            "language": language,
            "scope": None,
            "defined_in": file_path,
            "defined_line": node.start_point[0] + 1,
        })
        if body_node is not None:
            for child in body_node.children:
                if child.type in ("method_declaration", "constructor_declaration", "function_definition"):
                    self._add_generic_function(
                        child,
                        source_bytes,
                        file_path,
                        units,
                        symbols,
                        calls,
                        language=language,
                        unit_type="method",
                        scope=class_name,
                    )

    def _add_generic_import(
        self, node, source_bytes, file_path, imports
    ):
        content = self._node_text(source_bytes, node)
        imported_module = ""
        for child in node.children:
            if child.type in ("scoped_identifier", "identifier"):
                imported_module = self._node_text(source_bytes, child)
                break
            if child.type in ("string_literal", "system_lib_string"):
                imported_module = self._node_text(source_bytes, child).strip("\"'<>")
                break
        imports.append({
            "source_file": file_path,
            "imported_module": imported_module,
            "imported_names": [imported_module.split(".")[-1]] if imported_module else [],
            "line": node.start_point[0] + 1,
            "content": content,
        })


__all__ = ["TreeSitterExtractor", "EXTENSION_TO_LANG"]
