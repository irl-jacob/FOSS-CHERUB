#!/usr/bin/env python3

import os
import json
import shutil
import re
import ast
import argparse
from pathlib import Path
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, field

import pandas as pd
from datetime import datetime
import logging
from scanner.native_python import scan_python

torch = None  # Loaded only when local inference is requested.



# ----------------------------------------------------------------------
# Logging
# ----------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)


# ----------------------------------------------------------------------
# Typed finding schema
# ----------------------------------------------------------------------
@dataclass
class Finding:
    """Common finding schema used across scanner, CRAG, and API layers."""

    id: Optional[str] = None
    scan_id: Optional[str] = None
    repository_id: Optional[str] = None
    source: str = ""
    cwe_id: Optional[str] = None
    severity: Optional[str] = None
    file_path: str = ""
    line_number: int = 0
    code_snippet: Optional[str] = None
    taint_flow: Optional[str] = None
    primary_language: Optional[str] = None
    retrieval_state: str = "NOT_RETRIEVED"
    retrieval_score: Optional[float] = None
    evidence_ids: List[str] = field(default_factory=list)
    llm_conclusion: Optional[str] = None
    llm_confidence: Optional[float] = None
    verification_status: str = "unverified"


# ----------------------------------------------------------------------
# Multi-language Taint Tracker
# ----------------------------------------------------------------------
class MultiLanguageTaintTracker:
    """
    AST-based taint analysis for Python, JavaScript, Java, C/C++.
    Tracks data flow from sources (user input) to sinks (dangerous functions).
    """
    
    def __init__(self):
        self.init_tree_sitter()
        
    def init_tree_sitter(self):
        """Initialize tree-sitter parsers for multiple languages."""
        try:
            from tree_sitter import Language, Parser
            import tree_sitter_python as tspython
            import tree_sitter_javascript as tsjs
            import tree_sitter_java as tsjava
            import tree_sitter_c as tsc
            import tree_sitter_cpp as tscpp
            
            self.parsers = {
                'python': Parser(Language(tspython.language())),
                'javascript': Parser(Language(tsjs.language())),
                'java': Parser(Language(tsjava.language())),
                'c': Parser(Language(tsc.language())),
                'cpp': Parser(Language(tscpp.language())),
            }
            self.tree_sitter_available = True
            logger.info("Tree-sitter parsers loaded for multi-language taint tracking")
        except ImportError:
            self.tree_sitter_available = False
            logger.warning("Tree-sitter not available - falling back to Python AST only")
    
    def get_language_key(self, file_path: str) -> Optional[str]:
        """Map file extension to parser key."""
        from scanner.languages import language_for_path
        return language_for_path(file_path)
    
    def analyze_file(self, file_path: str, line_number: int) -> Dict[str, Any]:
        """
        Run taint analysis on a file at a specific line.
        Returns: {'is_tainted': bool, 'flow': str, 'confidence': str}
        """
        lang_key = self.get_language_key(file_path)
        
        # Python: use AST module (most accurate)
        if lang_key == 'python' and file_path.endswith('.py'):
            return self._analyze_python_ast(file_path, line_number)
        
        # Other languages: use tree-sitter
        if self.tree_sitter_available and lang_key in self.parsers:
            return self._analyze_with_tree_sitter(file_path, line_number, lang_key)
        
        return {'is_tainted': None, 'flow': 'Language not supported for taint analysis', 'confidence': 'low'}
    
    # ------------------------------------------------------------------
    # Python AST Taint Tracking
    # ------------------------------------------------------------------
    def _analyze_python_ast(self, file_path: str, line_number: int) -> Dict[str, Any]:
        """High-precision Python taint tracking using AST."""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                source = f.read()
            tree = ast.parse(source)
        except Exception as e:
            return {'is_tainted': None, 'flow': f'Parse error: {e}', 'confidence': 'low'}

        TAINT_SOURCES = {
            'request.args', 'request.form', 'request.GET', 'request.POST',
            'request.json', 'request.data', 'request.cookies',
            'input', 'os.environ', 'sys.argv', 'open',
        }
        TAINT_SINKS = {
            'eval', 'exec', 'compile', '__import__',
            'os.system', 'subprocess.run', 'subprocess.call', 'subprocess.Popen',
            'cursor.execute', 'conn.execute', 'execute',
            'pickle.loads', 'yaml.load',
        }

        class TaintTracker(ast.NodeVisitor):
            def __init__(self, target_line):
                self.target_line = target_line
                self.tainted_vars = set()
                self.flow_path = []
                self.is_dangerous = False

            def visit_Assign(self, node):
                """Track variable assignments."""
                for source in TAINT_SOURCES:
                    if self._contains_call(node.value, source):
                        for target in node.targets:
                            if isinstance(target, ast.Name):
                                self.tainted_vars.add(target.id)
                                self.flow_path.append(
                                    f"Line {node.lineno}: {target.id} ← {source}() [TAINT SOURCE]"
                                )
                
                # Propagate taint through assignments
                if isinstance(node.value, ast.Name) and node.value.id in self.tainted_vars:
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            self.tainted_vars.add(target.id)
                            self.flow_path.append(
                                f"Line {node.lineno}: {target.id} ← {node.value.id} [PROPAGATE]"
                            )
                
                self.generic_visit(node)

            def visit_Call(self, node):
                """Check if sink receives tainted data."""
                if node.lineno == self.target_line:
                    func_name = self._get_func_name(node.func)
                    if any(sink in func_name for sink in TAINT_SINKS):
                        # Check arguments
                        for arg in node.args:
                            if isinstance(arg, ast.Name) and arg.id in self.tainted_vars:
                                self.is_dangerous = True
                                self.flow_path.append(
                                    f"Line {node.lineno}: {func_name}({arg.id}) [TAINTED SINK] ❌"
                                )
                                return
                            # Check f-strings and formatted strings
                            if isinstance(arg, ast.JoinedStr):
                                for val in arg.values:
                                    if isinstance(val, ast.FormattedValue):
                                        if isinstance(val.value, ast.Name) and val.value.id in self.tainted_vars:
                                            self.is_dangerous = True
                                            self.flow_path.append(
                                                f"Line {node.lineno}: {func_name}(f-string with {val.value.id}) [TAINTED SINK] ❌"
                                            )
                                            return
                        
                        # Sink found but args are safe
                        self.flow_path.append(
                            f"Line {node.lineno}: {func_name}() [SINK - safe args] ✅"
                        )
                self.generic_visit(node)

            def _contains_call(self, node, pattern):
                """Check if node contains a call matching pattern."""
                if isinstance(node, ast.Call):
                    name = self._get_func_name(node.func)
                    return pattern in name
                for child in ast.walk(node):
                    if isinstance(child, ast.Call):
                        name = self._get_func_name(child.func)
                        if pattern in name:
                            return True
                return False

            def _get_func_name(self, node):
                """Extract function/method name."""
                if isinstance(node, ast.Name):
                    return node.id
                elif isinstance(node, ast.Attribute):
                    parts = []
                    current = node
                    while isinstance(current, ast.Attribute):
                        parts.append(current.attr)
                        current = current.value
                    if isinstance(current, ast.Name):
                        parts.append(current.id)
                    return '.'.join(reversed(parts))
                return ''

        tracker = TaintTracker(line_number)
        tracker.visit(tree)
        
        return {
            'is_tainted': tracker.is_dangerous,
            'flow': '\n'.join(tracker.flow_path) if tracker.flow_path else 'No taint path found',
            'tainted_vars': list(tracker.tainted_vars),
            'confidence': 'high' if tracker.flow_path else 'medium',
            'ast_tree': self._generate_ast_tree(tree, line_number)
        }
    
    def _generate_ast_tree(self, tree, target_line: int, context: int = 3) -> str:
        """Generate a comprehensive visual AST tree representation around the target line."""
        try:
            import ast
            
            class EnhancedASTVisualizer(ast.NodeVisitor):
                def __init__(self, target_line, context):
                    self.target_line = target_line
                    self.context = context
                    self.tree_lines = []
                    self.depth = 0
                    self.node_count = 0
                    self.vulnerability_nodes = []
                    
                def visit(self, node):
                    self.node_count += 1
                    if hasattr(node, 'lineno'):
                        line_diff = abs(node.lineno - self.target_line)
                        if line_diff <= self.context:
                            indent = "  " * self.depth
                            marker = ">>> " if node.lineno == self.target_line else "    "
                            
                            # Enhanced node information
                            node_info = f"{marker}{indent}{node.__class__.__name__}"
                            
                            # Add detailed node attributes
                            if hasattr(node, 'name'):
                                node_info += f"(name='{node.name}')"
                            elif hasattr(node, 'id'):
                                node_info += f"(id='{node.id}')"
                            elif hasattr(node, 'attr'):
                                node_info += f"(attr='{node.attr}')"
                            elif hasattr(node, 'arg'):
                                node_info += f"(arg='{node.arg}')"
                            elif hasattr(node, 's') and isinstance(node.s, str):
                                node_info += f"(value='{node.s[:20]}...')"
                            elif hasattr(node, 'n'):
                                node_info += f"(value={node.n})"
                            
                            # Mark potentially dangerous nodes
                            if isinstance(node, (ast.Call, ast.Attribute)) and node.lineno == self.target_line:
                                node_info += " [VULNERABILITY POINT]"
                                self.vulnerability_nodes.append(node.__class__.__name__)
                            
                            node_info += f" [line {node.lineno}]"
                            self.tree_lines.append(node_info)
                    
                    self.depth += 1
                    self.generic_visit(node)
                    self.depth -= 1
                
                def get_summary(self):
                    return f"\n--- AST Summary ---\nTotal nodes analyzed: {self.node_count}\nVulnerability nodes: {', '.join(self.vulnerability_nodes) if self.vulnerability_nodes else 'None'}\n"
            
            visualizer = EnhancedASTVisualizer(target_line, context)
            visualizer.visit(tree)
            
            result = "\n".join(visualizer.tree_lines) if visualizer.tree_lines else "No AST nodes found"
            result += visualizer.get_summary()
            return result
        except Exception as e:
            return f"AST generation error: {e}"

    # ------------------------------------------------------------------
    # Tree-sitter Multi-language Taint Tracking
    # ------------------------------------------------------------------
    def _analyze_with_tree_sitter(self, file_path: str, line_number: int, lang_key: str) -> Dict[str, Any]:
        """
        Generic taint tracking using tree-sitter for JS/Java/C/C++.
        Less precise than AST but works across languages.
        """
        try:
            with open(file_path, 'rb') as f:
                code = f.read()
            
            parser = self.parsers[lang_key]
            tree = parser.parse(code)
            
            # Language-specific taint sources and sinks
            sources, sinks = self._get_lang_patterns(lang_key)
            
            # Find all function calls
            tainted_vars = set()
            flow_path = []
            is_dangerous = False
            
            def find_calls(node, depth=0):
                nonlocal is_dangerous
                
                if depth > 50:  # Prevent deep recursion
                    return
                
                # Check if this is a function call
                if node.type in ['call_expression', 'function_call', 'call']:
                    func_name = self._extract_function_name(node, code)
                    node_line = node.start_point[0] + 1
                    
                    # Is it a taint source?
                    if any(src in func_name for src in sources):
                        # Try to find variable assignment
                        parent = node.parent
                        if parent and parent.type in ['variable_declarator', 'assignment_expression', 'local_variable_declaration']:
                            var_name = self._extract_var_name(parent, code)
                            if var_name:
                                tainted_vars.add(var_name)
                                flow_path.append(f"Line {node_line}: {var_name} ← {func_name}() [SOURCE]")
                    
                    # Is it our target sink?
                    if node_line == line_number and any(sink in func_name for sink in sinks):
                        # Check if arguments are tainted
                        args_node = self._get_arguments_node(node)
                        if args_node:
                            for arg in args_node.children:
                                arg_text = code[arg.start_byte:arg.end_byte].decode('utf-8', errors='ignore')
                                if any(var in arg_text for var in tainted_vars):
                                    is_dangerous = True
                                    flow_path.append(f"Line {node_line}: {func_name}(tainted) [SINK] ❌")
                                    return
                        
                        flow_path.append(f"Line {node_line}: {func_name}() [SINK - safe] ✅")
                
                # Recurse
                for child in node.children:
                    find_calls(child, depth + 1)
            
            find_calls(tree.root_node)
            
            return {
                'is_tainted': is_dangerous,
                'flow': '\n'.join(flow_path) if flow_path else f'No taint flow found ({lang_key})',
                'confidence': 'medium'
            }
        
        except Exception as e:
            return {'is_tainted': None, 'flow': f'Tree-sitter error: {e}', 'confidence': 'low'}
    
    def _get_lang_patterns(self, lang_key: str):
        """Get taint sources and sinks per language."""
        patterns = {
            'javascript': (
                ['req.query', 'req.body', 'req.params', 'location.search', 'document.cookie', 'process.env'],
                ['eval', 'Function', 'setTimeout', 'setInterval', 'innerHTML', 'document.write', 'dangerouslySetInnerHTML']
            ),
            'java': (
                ['getParameter', 'getHeader', 'getCookies', 'getQueryString', 'System.getenv'],
                ['Runtime.exec', 'ProcessBuilder', 'eval', 'executeQuery', 'executeUpdate']
            ),
            'c': (
                ['getenv', 'fgets', 'gets', 'scanf', 'fscanf'],
                ['system', 'popen', 'exec', 'strcpy', 'sprintf', 'strcat']
            ),
            'cpp': (
                ['getenv', 'cin', 'fgets', 'gets'],
                ['system', 'popen', 'exec', 'strcpy', 'sprintf']
            ),
        }
        return patterns.get(lang_key, ([], []))
    
    def _extract_function_name(self, node, code: bytes) -> str:
        """Extract function name from call node."""
        for child in node.children:
            if child.type in ['identifier', 'member_expression', 'field_expression', 'method_invocation']:
                return code[child.start_byte:child.end_byte].decode('utf-8', errors='ignore')
        return ''
    
    def _extract_var_name(self, node, code: bytes) -> str:
        """Extract variable name from assignment/declaration."""
        for child in node.children:
            if child.type in ['identifier', 'variable_declarator']:
                text = code[child.start_byte:child.end_byte].decode('utf-8', errors='ignore')
                # Clean up (remove type info, etc.)
                return text.split('=')[0].strip().split()[-1]
        return ''
    
    def _get_arguments_node(self, call_node):
        """Find the arguments list node."""
        for child in call_node.children:
            if child.type in ['arguments', 'argument_list']:
                return child
        return None


# ----------------------------------------------------------------------
# Main Scanner Class
# ----------------------------------------------------------------------
class FOSSCHERUBScanner:
    """
    Native Python AST scanner with optional local model analysis:
    - Qwen CWE classification
    - PostgreSQL CVE/CWE enrichment
    """

    def __init__(self, db_config=None, model_path: Optional[str] = None):
        self.model_path = model_path
        self.qwen_tokenizer = None
        self.qwen_model = None
        self.device = None
        self._model_loaded = False

        logger.info("=" * 60)
        logger.info("FOSS-CHERUB Scanner v2.0 (Multi-language Taint Tracking)")
        logger.info("=" * 60)

        self.db_conn = None
        self._init_mappings()
        self.taint_tracker = MultiLanguageTaintTracker() if model_path and os.path.isdir(model_path) else None
        self.last_scan_engine = "native-python"
        self.last_scan_warning = None
        self.scan_coverage: Dict[str, Any] = {}

    def _ensure_model_loaded(self) -> bool:
        """Lazily load the Qwen model on first use. Returns False if unavailable."""
        if self._model_loaded:
            return self.qwen_model is not None

        if not self.model_path or not os.path.isdir(self.model_path):
            logger.warning(
                f"⚠️  Model path not found: {self.model_path}. "
                "LLM features will be unavailable."
            )
            self._model_loaded = True
            return False

        try:
            global torch
            import torch
            from transformers import AutoTokenizer, AutoModelForCausalLM
            logger.info(f"Loading Qwen model from: {self.model_path}")
            self.qwen_tokenizer = AutoTokenizer.from_pretrained(
                self.model_path,
                trust_remote_code=True,
            )
            self.qwen_model = AutoModelForCausalLM.from_pretrained(
                self.model_path,
                torch_dtype=torch.float16,
                device_map="auto",
                trust_remote_code=True,
            )
            self.device = "cuda" if torch.cuda.is_available() else "cpu"
            logger.info(f"Qwen model loaded on {self.device}")
        except Exception as e:
            logger.error(f"Model initialization failed: {e}")
            self.qwen_model = None
            self.qwen_tokenizer = None
            self.device = None
        finally:
            self._model_loaded = True

        return self.qwen_model is not None

    def _init_mappings(self):
        """Initialize language and CWE mappings."""
        self.language_extensions = {
            "Java": [".java"],
            "Python": [".py"],
            "JavaScript": [".js", ".jsx", ".ts", ".tsx"],
            "C": [".c", ".h"],
            "C++": [".cpp", ".cc", ".cxx", ".hpp", ".hxx", ".h++"],
            "PHP": [".php"],
            "C#": [".cs"],
            "Go": [".go"],
            "Ruby": [".rb"],
            "Rust": [".rs"],
        }

        self.cwe_to_vulnerability_name = {
            "CWE-79": "Cross-Site Scripting (XSS)",
            "CWE-89": "SQL Injection",
            "CWE-78": "OS Command Injection",
            "CWE-95": "Code Injection (eval/exec)",
            "CWE-22": "Path Traversal",
            "CWE-120": "Buffer Overflow",
            "CWE-502": "Insecure Deserialization",
            "CWE-798": "Hardcoded Credentials",
            "CWE-327": "Weak Cryptographic Algorithm",
            "CWE-20": "Input Validation Failure",
            "CWE-200": "Information Exposure",
            "CWE-287": "Authentication Bypass",
            "CWE-319": "Cleartext Transmission",
            "CWE-352": "Cross-Site Request Forgery",
            "CWE-434": "Unrestricted File Upload",
            "CWE-601": "Open Redirect",
        }

        self.cwe_severity_map = {
            "CWE-89": "CRITICAL",
            "CWE-78": "CRITICAL",
            "CWE-95": "CRITICAL",
            "CWE-502": "CRITICAL",
            "CWE-79": "HIGH",
            "CWE-22": "HIGH",
            "CWE-120": "HIGH",
            # ... (keep your existing mappings)
        }

    # ------------------------------------------------------------------
    # Utility helpers
    # ------------------------------------------------------------------
    def clean_macos_artifacts(self, path: str) -> None:
        """Delete __MACOSX and .DS_Store files."""
        removed = 0
        for root, dirs, files in os.walk(path):
            if "__MACOSX" in dirs:
                p = os.path.join(root, "__MACOSX")
                shutil.rmtree(p, ignore_errors=True)
                removed += 1
            for f in files:
                if f == ".DS_Store":
                    p = os.path.join(root, f)
                    try:
                        os.remove(p)
                        removed += 1
                    except Exception:
                        pass
        if removed:
            logger.info(f"Cleaned {removed} macOS artifacts")

    def detect_language(self, file_path: str) -> str:
        ext = Path(file_path).suffix.lower()
        for lang, exts in self.language_extensions.items():
            if ext in exts:
                return lang
        return "Unknown"

    def extract_code_snippet(self, file_path: str, line_number: int, context: int = 2) -> str:
        """Extract lines around the finding."""
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
            if not lines:
                return ""
            idx = max(0, line_number - 1)
            start = max(0, idx - context)
            end = min(len(lines), idx + context + 1)
            out = []
            for i in range(start, end):
                mark = ">>> " if i == idx else "    "
                out.append(f"{mark}{lines[i].rstrip()}")
            return "\n".join(out)
        except Exception as e:
            return f"[Error reading file: {e}]"

    # ------------------------------------------------------------------
    # Native Python scanner
    # ------------------------------------------------------------------
    def run_native_scan(self, target_path: str) -> List[Dict[str, Any]]:
        """Run the built-in Python AST rules and collect coverage details."""
        findings, self.scan_coverage, warnings = scan_python(target_path)
        self.last_scan_engine = "native-python"
        self.last_scan_warning = " ".join(warnings) if warnings else None
        for warning in warnings:
            logger.warning(warning)
        logger.info("Native Python scanner found %d findings", len(findings))
        return findings

    def extract_cwe(self, finding: Dict[str, Any]) -> Optional[str]:
        """Read the CWE assigned by a built-in native rule."""
        return finding.get("extra", {}).get("metadata", {}).get("cwe")

    # ------------------------------------------------------------------
    # CWE / CVE enrichment (keep your existing methods)
    # ------------------------------------------------------------------
    def classify_cwe_with_qwen(self, message: str, code_snippet: str) -> str:
        """Use Qwen to classify CWE."""
        try:
            prompt = f"""You are a security expert. Analyze this vulnerability and identify the CWE ID.

Security Finding: {message}
Code:
{code_snippet[:200]}

Provide ONLY the CWE ID (format: CWE-XXX). Examples: CWE-79, CWE-89, CWE-78

CWE ID:"""

            inputs = self.qwen_tokenizer(prompt, return_tensors="pt").to(self.device)
            with torch.no_grad():
                outputs = self.qwen_model.generate(
                    **inputs,
                    max_new_tokens=20,
                    temperature=0.3,
                    do_sample=True,
                    top_p=0.9,
                )

            response = self.qwen_tokenizer.decode(outputs[0], skip_special_tokens=True)
            m = re.search(r"CWE-\d+", response, re.IGNORECASE)
            return m.group(0).upper() if m else "CWE-20"
        except Exception as e:
            logger.warning(f"CWE classification error: {e}")
            return "CWE-20"

    def generate_precise_vulnerability_name(self, message: str, code_snippet: str, cwe_id: str, language: str) -> str:
        """Use Qwen Coder to generate precise vulnerability names."""
        # First try enhanced static naming based on patterns
        static_name = self.generate_enhanced_vulnerability_name(message, code_snippet, cwe_id, language)
        if static_name and not static_name.lower().startswith('unknown'):
            return static_name
            
        try:
            prompt = f"""You are a cybersecurity expert. Analyze this code vulnerability and provide a precise, descriptive vulnerability name.

Language: {language}
CWE: {cwe_id}
Message: {message}
Code:
{code_snippet[:300]}

Provide a precise vulnerability name that describes exactly what the security issue is. Be specific about the attack vector and impact.

Examples:
- "SQL Injection via Unsanitized User Input in Login Form"
- "Cross-Site Scripting through Unescaped Output in Comment System"
- "Command Injection in File Processing Function"
- "Hardcoded Database Credentials in Configuration File"

Vulnerability Name:"""

            inputs = self.qwen_tokenizer(prompt, return_tensors="pt").to(self.device)
            with torch.no_grad():
                outputs = self.qwen_model.generate(
                    **inputs,
                    max_new_tokens=50,
                    temperature=0.1,
                    do_sample=True,
                    top_p=0.9,
                )

            response = self.qwen_tokenizer.decode(outputs[0], skip_special_tokens=True)
            # Extract the vulnerability name after the prompt
            if "Vulnerability Name:" in response:
                vuln_name = response.split("Vulnerability Name:")[-1].strip()
                # Clean up the response
                vuln_name = vuln_name.split('\n')[0].strip()
                if vuln_name and len(vuln_name) > 10 and not vuln_name.lower().startswith('unknown'):
                    return vuln_name
        except Exception as e:
            logger.warning(f"Precise vulnerability naming error: {e}")
        
        # Final fallback to basic naming
        return self.generate_vulnerability_name(message, cwe_id)
    
    def generate_enhanced_vulnerability_name(self, message: str, code_snippet: str, cwe_id: str, language: str) -> str:
        """Generate enhanced vulnerability names based on code patterns and context."""
        cwe_clean = cwe_id.split(":")[0].strip() if ":" in cwe_id else cwe_id
        message_lower = message.lower()
        code_lower = code_snippet.lower()
        
        # Pattern-based naming for common vulnerabilities
        if "sql" in message_lower or "execute" in code_lower:
            if "cursor.execute" in code_lower or "conn.execute" in code_lower:
                return "SQL Injection via Dynamic Query Construction"
            elif "format" in code_lower or "%" in code_snippet:
                return "SQL Injection via String Formatting"
            return "SQL Injection Vulnerability"
        
        if "eval" in code_lower or "exec" in code_lower:
            if "request" in code_lower or "input" in code_lower:
                return "Code Injection via User Input Evaluation"
            return "Code Injection via Dynamic Code Execution"
        
        if "os.system" in code_lower or "subprocess" in code_lower:
            return "Command Injection via System Call"
        
        if "password" in code_lower or "api_key" in code_lower or "secret" in code_lower:
            return "Hardcoded Credentials in Source Code"
        
        if "md5" in code_lower or "sha1" in code_lower:
            return "Weak Cryptographic Hash Function Usage"
        
        if "innerHTML" in code_lower or "document.write" in code_lower:
            return "Cross-Site Scripting via DOM Manipulation"
        
        # Fallback to CWE-based naming
        return self.generate_vulnerability_name(message, cwe_id)
    
    def generate_vulnerability_name(self, message: str, cwe_id: str) -> str:
        """Generate human-readable vuln name with enhanced context."""
        cwe_clean = cwe_id.split(":")[0].strip() if ":" in cwe_id else cwe_id
        if cwe_clean in self.cwe_to_vulnerability_name:
            base_name = self.cwe_to_vulnerability_name[cwe_clean]
            # Add context from message if available
            if "taint" in message.lower():
                return f"{base_name} (Taint Analysis)"
            elif "injection" in message.lower():
                return f"{base_name} (Injection Pattern)"
            return base_name
        return f"Security Vulnerability ({cwe_clean})"

    def query_cve_database(self, cwe_id: str, language: str = None) -> List[Dict[str, Any]]:
        """Query CVE database - using mock data only."""
        return []

    def calculate_severity(self, cwe_id: str, cvss_score: Optional[float]) -> str:
        """Calculate severity from CWE and CVSS."""
        cwe_clean = cwe_id.split(":")[0].strip() if ":" in cwe_id else cwe_id
        if cwe_clean in self.cwe_severity_map:
            return self.cwe_severity_map[cwe_clean]
        if cvss_score is not None:
            try:
                s = float(cvss_score)
                if s >= 9.0:
                    return "CRITICAL"
                if s >= 7.0:
                    return "HIGH"
                if s >= 4.0:
                    return "MEDIUM"
                return "LOW"
            except Exception:
                pass
        return "MEDIUM"

    # ------------------------------------------------------------------
    # Enhanced False Positive Filter with Taint Tracking
    # ------------------------------------------------------------------
    def refine_vulnerability(self, v: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Enhanced refinement with taint tracking.
        Drops findings where dangerous functions don't receive tainted input.
        """
        # Collect all text we have
        text_fields = []
        for key in ("vulnerability", "ai_explanation", "details", "message", "raw_message"):
            val = v.get(key)
            if isinstance(val, str):
                text_fields.append(val)

        code = v.get("code_snippet") or ""
        text_fields.append(code)
        text_blob = " ".join(text_fields).lower()

        # Reduced false positive filtering - only drop obvious non-vulnerabilities
        NEG_PATTERNS = [
            "not vulnerable", "no vulnerable code", "this code is safe",
            "false positive",
        ]
        if any(pat in text_blob for pat in NEG_PATTERNS):
            logger.info(f"Dropping: 'not vulnerable' text in {v.get('file_path')}:{v.get('line_number')}")
            return None

        # ✨ Taint analysis filter - DISABLED to show all findings
        taint_flow = v.get('taint_flow', '')
        taint_confidence = v.get('taint_confidence', 'low')
        
        # Don't drop findings based on taint analysis - let users decide
        # if 'SINK - safe' in taint_flow and taint_confidence == 'high' and 'No taint path found' not in taint_flow:
        #     logger.info(
        #         f"✅ Dropping FP (no tainted data flow): {v.get('file_path')}:{v.get('line_number')}\n"
        #         f"   Flow: {taint_flow}"
        #     )
        #     return None
        
        # Log confirmed tainted flows
        if 'TAINTED SINK' in taint_flow:
            logger.info(
                f"❌ Confirmed tainted flow: {v.get('file_path')}:{v.get('line_number')}\n"
                f"   {taint_flow}"
            )
        
        # Also: if the short name itself is literally "Not Vulnerable", kill it
        cwe = v.get('cwe_id', '')
        vuln_name = (v.get("vulnerability") or "").strip().lower()
        if vuln_name.startswith("not vulnerable") or vuln_name == "no vulnerability":
            logger.info(
                f"Dropping finding with 'Not Vulnerable' name: "
                f"file={v.get('file_path')} line={v.get('line_number')} cwe={cwe}"
            )
            return None

        # -----------------------------
        # 2) Eval / exec: keep only real calls, filter regex methods
        # -----------------------------
        if cwe == "CWE-95":
            # Drop regex .exec() method calls (not dangerous)
            if '.exec(' in code or 'regex.exec(' in code.lower() or '/.*/.exec(' in code:
                logger.info(
                    f"Dropping regex exec() method (not eval): "
                    f"file={v.get('file_path')} line={v.get('line_number')}"
                )
                return None
            # Only drop if it's clearly not a real eval/exec call (like in minified JS)
            if not self._contains_real_eval_call(code):
                logger.info(
                    f"Dropping eval FP (no real eval/exec call): "
                    f"file={v.get('file_path')} line={v.get('line_number')}"
                )
                return None
            v["cwe_id"] = "CWE-95"

        # -----------------------------
        # 3) SQL: drop safe, normalize dangerous
        # -----------------------------
        if "cursor.execute" in code or "conn.execute" in code:
            up = code.upper()
            # Parameterized SELECT -> safe
            if re.search(r"\b(?:cursor|conn)\.execute\s*\([^,\n]+,\s*", code) and "SELECT" in up:
                logger.info(
                    f"Dropping parameterized SQL (safe): "
                    f"file={v.get('file_path')} line={v.get('line_number')}"
                )
                return None
            # Constant DDL -> safe
            if "CREATE TABLE" in up and "user_input" not in code.lower():
                logger.info(
                    f"Dropping constant DDL SQL (safe): "
                    f"file={v.get('file_path')} line={v.get('line_number')}"
                )
                return None
            # Remaining SELECT -> treat as SQL injection-ish
            if "SELECT" in up:
                v["cwe_id"] = "CWE-89"

        # -----------------------------
        # 4) XSS: escaped input should be safe
        # -----------------------------
        if "CWE-79" in cwe or "xss" in text_blob:
            if "escape(" in code and "request.args" in code:
                logger.info(
                    f"Dropping escaped XSS (safe): "
                    f"file={v.get('file_path')} line={v.get('line_number')}"
                )
                return None

        # -----------------------------
        # 5) Command injection - normalize CWE
        # -----------------------------
        if "os.system(" in code:
            v["cwe_id"] = "CWE-78"

        return v

    def _contains_real_eval_call(self, code: str) -> bool:
        """Check if code contains actual eval/exec calls (not regex methods)."""
        try:
            # Remove comments and strings to avoid false positives
            lines = code.split('\n')
            clean_lines = []
            for line in lines:
                # Remove comments
                if '#' in line:
                    line = line[:line.index('#')]
                if '//' in line:
                    line = line[:line.index('//')]
                # Remove string literals (basic approach)
                line = re.sub(r'["\'][^"\']*["\']', '', line)
                clean_lines.append(line)
            
            clean_code = '\n'.join(clean_lines)
            
            # Check for actual eval/exec function calls, but exclude regex methods
            if re.search(r'\.exec\s*\(', clean_code):  # Regex .exec() method
                return False
            if re.search(r'/.*/.exec\s*\(', clean_code):  # Regex literal .exec()
                return False
                
            # Check for actual dangerous eval/exec calls
            return bool(re.search(r'\b(eval|exec)\s*\([^.]', clean_code))
        except Exception:
            return False

    # ------------------------------------------------------------------
    # Main Scan
    # ------------------------------------------------------------------
    def scan_path(self, target_path: str) -> pd.DataFrame:
        """Scan target with multi-language taint tracking and batch GPU processing."""
        target_path = os.path.abspath(target_path)
        logger.info("\n" + "=" * 60)
        logger.info(f"Scanning: {target_path}")
        logger.info("=" * 60)

        native_findings = self.run_native_scan(target_path)
        if not self.taint_tracker:
            records = []
            for index, finding in enumerate(native_findings, start=1):
                extra = finding["extra"]
                cwe = extra["metadata"]["cwe"]
                records.append(dict(
                    sno=index,
                    source=self.last_scan_engine,
                    primary_language="Python",
                    vulnerability=extra["message"],
                    severity=self.calculate_severity(cwe, None),
                    cwe_id=cwe,
                    cve_id=None,
                    file_path=finding["path"],
                    line_number=finding["start"]["line"],
                    code_snippet=extra["line"],
                    taint_flow=None,
                    retrieval_state="NOT_RETRIEVED",
                    retrieval_score=None,
                    evidence_ids=[],
                    llm_conclusion=None,
                    verification_status="unverified",
                ))
            return pd.DataFrame.from_records(records)
        records: List[Dict[str, Any]] = []
        
        # Process findings in batches for GPU efficiency - MAXIMUM SPEED
        batch_size = 16  # Increased for 32GB RAM
        findings_batches = [native_findings[i:i+batch_size] for i in range(0, len(native_findings), batch_size)]
        
        logger.info(f"Processing {len(native_findings)} findings in {len(findings_batches)} batches (batch_size={batch_size})")

        for batch_idx, batch in enumerate(findings_batches):
            logger.info(f"Processing batch {batch_idx+1}/{len(findings_batches)}")
            batch_records = self._process_findings_batch(batch, target_path)
            records.extend(batch_records)

        df = pd.DataFrame(records)
        if not df.empty:
            # A source-code finding has no assigned CVE unless verified for this exact product.
            df["cve_id"] = None

            severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
            df["severity_rank"] = df["severity"].map(severity_order).fillna(4)
            df = df.sort_values("severity_rank").drop(columns=["severity_rank"])
            df["sno"] = range(1, len(df) + 1)
            
        logger.info(f"\n✅ Final findings after taint-based refinement: {len(df)}")
        if not df.empty:
            for sev, count in df["severity"].value_counts().items():
                logger.info(f"  {sev}: {count}")
            
            # Log incremental analysis summary
            taint_confirmed = len(df[df['taint_flow'].str.contains('TAINTED SINK', na=False)])
            taint_safe = len(df[df['taint_flow'].str.contains('SINK - safe', na=False)])
            logger.info(f"\n🔍 Taint Analysis Summary:")
            logger.info(f"  Confirmed tainted flows: {taint_confirmed}")
            logger.info(f"  Safe sinks detected: {taint_safe}")
            logger.info(f"  Enhanced AI analysis: {len(df)} findings")

        return df
    
    def _process_findings_batch(self, batch: List[Dict[str, Any]], target_path: str) -> List[Dict[str, Any]]:
        """Process a batch of findings with parallel GPU inference."""
        records = []
        
        # Prepare all prompts for batch processing
        batch_data = []
        for f in batch:
            try:
                file_path = f.get("path", "")
                line = f.get("start", {}).get("line", 0)
                message = f.get("extra", {}).get("message", "")

                abs_file = file_path if os.path.isabs(file_path) else os.path.join(target_path, file_path)
                code_snippet = self.extract_code_snippet(abs_file, line)
                language = self.detect_language(file_path)

                cwe_id = self.extract_cwe(f)
                if not cwe_id:
                    cwe_id = self.classify_cwe_with_qwen(message, code_snippet)

                # Use Qwen Coder to generate precise vulnerability name
                vuln_name = self.generate_precise_vulnerability_name(message, code_snippet, cwe_id, language)
                cwe_clean = cwe_id.split(":")[0].strip() if ":" in cwe_id else cwe_id

                # A CWE is a weakness class; no CVE is assigned by source scanning.
                cve_id = None
                cvss_score = None

                severity = self.calculate_severity(cwe_clean, cvss_score)

                        # Run enhanced taint analysis for all findings
                taint_result = None
                try:
                    if os.path.exists(abs_file):
                        taint_result = self.taint_tracker.analyze_file(abs_file, line)
                        # Log taint analysis results for incremental improvements
                        if taint_result and taint_result.get('is_tainted'):
                            logger.info(f"🔍 Taint confirmed: {file_path}:{line} - {taint_result.get('confidence', 'unknown')} confidence")
                        elif taint_result and taint_result.get('is_tainted') is False:
                            logger.info(f"✅ Taint analysis: {file_path}:{line} appears safe")
                except Exception as e:
                    logger.warning(f"Taint analysis failed for {file_path}:{line}: {e}")

                # Generate comprehensive AI analysis
                ai_analysis = self.generate_comprehensive_analysis(
                    vuln_name, 
                    code_snippet, 
                    cwe_clean, 
                    language,
                    taint_result['flow'] if taint_result else "",
                    taint_result.get('ast_tree', '') if taint_result else ""
                )
                
                # Generate additional analysis data
                vulnerability_patterns = self._extract_vulnerability_patterns(code_snippet, cwe_clean, language)
                remediation_priority = self._calculate_remediation_priority(severity, cwe_clean, taint_result)
                complexity_metrics = self._calculate_complexity_metrics(code_snippet, language)
                compliance_violations = self._check_compliance_violations(cwe_clean, language)
                business_impact = self._assess_business_impact(cwe_clean, severity)
                
                record = {
                    "sno": len(records) + 1,
                    "primary_language": language,
                    "vulnerability": vuln_name,
                    "cve_id": None,
                    "severity": severity,
                    "cwe_id": cwe_clean,
                    "file_path": file_path,
                    "line_number": str(line),
                    "code_snippet": code_snippet[:500],
                    "taint_flow": taint_result['flow'] if taint_result else "No taint analysis available",
                    "taint_confidence": taint_result['confidence'] if taint_result else "low",
                    "ast_tree": taint_result.get('ast_tree', 'No AST available') if taint_result else "No AST available",
                    "code_analysis": ai_analysis.get("code_analysis", ""),
                    "ai_mitigation": ai_analysis.get("ai_mitigation", ""),
                    "ast_insights": ai_analysis.get("ast_insights", ""),
                    "corrected_code": ai_analysis.get("corrected_code", ""),
                    # Enhanced findings sections
                    "code_quality_improvements": ai_analysis.get("code_quality_improvements", ""),
                    "safer_coding_alternatives": ai_analysis.get("safer_coding_alternatives", ""),
                    "ast_structure_analysis": ai_analysis.get("ast_structure_analysis", ""),
                    "security_best_practices": ai_analysis.get("security_best_practices", ""),
                    "performance_impact": ai_analysis.get("performance_impact", ""),
                    "vulnerability_patterns": vulnerability_patterns,
                    "remediation_priority": remediation_priority,
                    "code_complexity_metrics": complexity_metrics,
                    "compliance_violations": compliance_violations,
                    "business_impact": business_impact
                }
                
                logger.debug(f"Created finding for {file_path}:{line} with CWE {cwe_clean}")

                batch_data.append({
                    'finding': f,
                    'file_path': file_path,
                    'abs_file': abs_file,
                    'line': line,
                    'message': message,
                    'code_snippet': code_snippet,
                    'language': language,
                    'cwe_id': cwe_id,
                    'vuln_name': vuln_name,
                    'cwe_clean': cwe_clean,
                    'cve_id': cve_id,
                    'cvss_score': cvss_score,
                    'severity': severity,
                    'taint_result': taint_result
                })
            except Exception as e:
                logger.warning(f"Error preparing finding: {e}")
                continue
        
        # Batch AI analysis for GPU efficiency
        if batch_data:
            ai_analyses = self._batch_generate_analysis(batch_data)
            
            for idx, data in enumerate(batch_data):
                try:
                    ai_analysis = ai_analyses[idx] if idx < len(ai_analyses) else {}
                    
                    # Generate additional analysis data
                    vulnerability_patterns = self._extract_vulnerability_patterns(
                        data['code_snippet'], data['cwe_clean'], data['language']
                    )
                    remediation_priority = self._calculate_remediation_priority(
                        data['severity'], data['cwe_clean'], data['taint_result']
                    )
                    complexity_metrics = self._calculate_complexity_metrics(
                        data['code_snippet'], data['language']
                    )
                    compliance_violations = self._check_compliance_violations(
                        data['cwe_clean'], data['language']
                    )
                    business_impact = self._assess_business_impact(
                        data['cwe_clean'], data['severity']
                    )
                    
                    record = {
                        "sno": len(records) + 1,
                        "source": self.last_scan_engine,
                        "primary_language": data['language'],
                        "vulnerability": data['vuln_name'],
                        "cve_id": data['cve_id'],
                        "severity": data['severity'],
                        "cwe_id": data['cwe_clean'],
                        "file_path": data['file_path'],
                        "line_number": str(data['line']),
                        "code_snippet": data['code_snippet'][:500],
                        "taint_flow": data['taint_result']['flow'] if data['taint_result'] else "No taint analysis available",
                        "taint_confidence": data['taint_result']['confidence'] if data['taint_result'] else "low",
                        "ast_tree": data['taint_result'].get('ast_tree', 'No AST available') if data['taint_result'] else "No AST available",
                        "code_analysis": ai_analysis.get("code_analysis", ""),
                        "ai_mitigation": ai_analysis.get("ai_mitigation", ""),
                        "ast_insights": ai_analysis.get("ast_insights", ""),
                        "corrected_code": ai_analysis.get("corrected_code", ""),
                        "code_quality_improvements": ai_analysis.get("code_quality_improvements", ""),
                        "safer_coding_alternatives": ai_analysis.get("safer_coding_alternatives", ""),
                        "ast_structure_analysis": ai_analysis.get("ast_structure_analysis", ""),
                        "security_best_practices": ai_analysis.get("security_best_practices", ""),
                        "performance_impact": ai_analysis.get("performance_impact", ""),
                        "vulnerability_patterns": vulnerability_patterns,
                        "remediation_priority": remediation_priority,
                        "code_complexity_metrics": complexity_metrics,
                        "compliance_violations": compliance_violations,
                        "business_impact": business_impact
                    }
                    
                    if record:
                        records.append(record)
                except Exception as e:
                    logger.warning(f"Error creating record: {e}")
                    continue
        
        return records
    
    def _batch_generate_analysis(self, batch_data: List[Dict[str, Any]]) -> List[Dict[str, str]]:
        """Generate AI analysis for multiple findings in parallel using GPU batching."""
        if not self._ensure_model_loaded():
            return [{} for _ in batch_data]
        try:
            # Prepare all prompts
            prompts = []
            for data in batch_data:
                taint_flow = data['taint_result']['flow'] if data['taint_result'] else ""
                ast_tree = data['taint_result'].get('ast_tree', '') if data['taint_result'] else ""
                
                prompt = f"""You are an expert cybersecurity analyst and code quality expert. Analyze this vulnerability comprehensively and provide structured insights.

=== VULNERABILITY CONTEXT ===
Type: {data['vuln_name']}
CWE: {data['cwe_id']}
Language: {data['language']}
Taint Flow: {taint_flow[:200] if taint_flow else 'Not available'}

=== VULNERABLE CODE ===
{data['code_snippet'][:400]}

=== AST ANALYSIS ===
{ast_tree[:300] if ast_tree else 'Not available'}

Provide a comprehensive analysis with the following sections:

## CODE ANALYSIS
[Analyze the vulnerable code patterns, data flow, and security implications]

## AI MITIGATION
[Provide specific, actionable mitigation strategies with priority levels]

## AST INSIGHTS
[Explain how the AST structure contributes to the vulnerability]

## CORRECTED CODE
[Provide secure code example with detailed explanations of changes]

## CODE QUALITY IMPROVEMENTS
[Suggest code quality improvements, refactoring opportunities, and maintainability enhancements]

## SAFER CODING ALTERNATIVES
[Provide safer coding patterns, libraries, and architectural alternatives]

## AST STRUCTURE ANALYSIS
[Detailed analysis of the AST structure and how it relates to the vulnerability]

## SECURITY BEST PRACTICES
[Language-specific security best practices and guidelines]

## PERFORMANCE IMPACT
[Analysis of performance implications and optimization suggestions]

Response:"""
                prompts.append(prompt)
            
            # Batch tokenization for GPU efficiency - MAXIMUM SPEED
            inputs = self.qwen_tokenizer(
                prompts,
                return_tensors="pt",
                padding=True,
                truncation=True,
                max_length=1536  # Reduced for speed
            ).to(self.device)
            
            logger.info(f"🚀 Running FAST batch GPU inference for {len(prompts)} findings...")
            
            # Batch generation with SPEED-OPTIMIZED parameters
            with torch.no_grad():
                outputs = self.qwen_model.generate(
                    **inputs,
                    max_new_tokens=1536,  # Reduced for speed
                    temperature=0.4,
                    do_sample=True,
                    top_p=0.85,
                    num_beams=1,  # Greedy decoding for speed
                    pad_token_id=self.qwen_tokenizer.eos_token_id,
                    use_cache=True,
                    num_return_sequences=1
                )
            
            # Decode all responses
            responses = self.qwen_tokenizer.batch_decode(outputs, skip_special_tokens=True)
            
            # Parse each response
            analyses = []
            for response in responses:
                if "Response:" in response:
                    full_response = response.split("Response:")[-1].strip()
                else:
                    # Try to extract after the last prompt marker
                    full_response = response.split("## CODE ANALYSIS")[0] if "## CODE ANALYSIS" not in response else response
                    full_response = response[response.rfind("Response:"):].replace("Response:", "").strip() if "Response:" in response else response
                
                sections = self._parse_analysis_sections(full_response)
                analyses.append(sections)
            
            logger.info(f"✅ Batch GPU inference completed for {len(analyses)} findings")
            return analyses
            
        except Exception as e:
            logger.warning(f"Batch AI analysis failed: {e}, falling back to individual processing")
            # Fallback to individual processing
            analyses = []
            for data in batch_data:
                taint_flow = data['taint_result']['flow'] if data['taint_result'] else ""
                ast_tree = data['taint_result'].get('ast_tree', '') if data['taint_result'] else ""
                analysis = self.generate_comprehensive_analysis(
                    data['vuln_name'],
                    data['code_snippet'],
                    data['cwe_clean'],
                    data['language'],
                    taint_flow,
                    ast_tree
                )
                analyses.append(analysis)
            return analyses
        if not df.empty:
            # A source-code finding has no assigned CVE unless verified for this exact product.
            df["cve_id"] = None

            severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
            df["severity_rank"] = df["severity"].map(severity_order).fillna(4)
            df = df.sort_values("severity_rank").drop(columns=["severity_rank"])
            df["sno"] = range(1, len(df) + 1)
            
        logger.info(f"\n✅ Final findings after taint-based refinement: {len(df)}")
        if not df.empty:
            for sev, count in df["severity"].value_counts().items():
                logger.info(f"  {sev}: {count}")
            
            # Log incremental analysis summary
            taint_confirmed = len(df[df['taint_flow'].str.contains('TAINTED SINK', na=False)])
            taint_safe = len(df[df['taint_flow'].str.contains('SINK - safe', na=False)])
            logger.info(f"\n🔍 Taint Analysis Summary:")
            logger.info(f"  Confirmed tainted flows: {taint_confirmed}")
            logger.info(f"  Safe sinks detected: {taint_safe}")
            logger.info(f"  Enhanced AI analysis: {len(df)} findings")

        return df

    def generate_comprehensive_analysis(self, vulnerability: str, code_snippet: str, cwe_id: str, language: str, taint_flow: str = "", ast_tree: str = "") -> Dict[str, str]:
        """Generate comprehensive AI-powered analysis with structured sections."""
        if not self._ensure_model_loaded():
            return {}
        try:
            # Enhanced prompt with structured sections
            prompt = f"""You are an expert cybersecurity analyst and code quality expert. Analyze this vulnerability comprehensively and provide structured insights.

=== VULNERABILITY CONTEXT ===
Type: {vulnerability}
CWE: {cwe_id}
Language: {language}
Taint Flow: {taint_flow[:200] if taint_flow else 'Not available'}

=== VULNERABLE CODE ===
{code_snippet[:400]}

=== AST ANALYSIS ===
{ast_tree[:300] if ast_tree else 'Not available'}

Provide a comprehensive analysis with the following sections:

## CODE ANALYSIS
[Analyze the vulnerable code patterns, data flow, and security implications]

## AI MITIGATION
[Provide specific, actionable mitigation strategies with priority levels]

## AST INSIGHTS
[Explain how the AST structure contributes to the vulnerability]

## CORRECTED CODE
[Provide secure code example with detailed explanations of changes]

## CODE QUALITY IMPROVEMENTS
[Suggest code quality improvements, refactoring opportunities, and maintainability enhancements]

## SAFER CODING ALTERNATIVES
[Provide safer coding patterns, libraries, and architectural alternatives]

## AST STRUCTURE ANALYSIS
[Detailed analysis of the AST structure and how it relates to the vulnerability]

## SECURITY BEST PRACTICES
[Language-specific security best practices and guidelines]

## PERFORMANCE IMPACT
[Analysis of performance implications and optimization suggestions]

Response:"""

            inputs = self.qwen_tokenizer(prompt, return_tensors="pt").to(self.device)
            with torch.no_grad():
                outputs = self.qwen_model.generate(
                    **inputs,
                    max_new_tokens=1536,
                    temperature=0.4,
                    do_sample=True,
                    top_p=0.85,
                    num_beams=1,
                    pad_token_id=self.qwen_tokenizer.eos_token_id
                )

            response = self.qwen_tokenizer.decode(outputs[0], skip_special_tokens=True)
            # Extract only the response part after the prompt
            if "Response:" in response:
                full_response = response.split("Response:")[-1].strip()
            else:
                full_response = response[len(prompt):].strip()
            
            # Parse structured sections
            sections = self._parse_analysis_sections(full_response)
            return sections
            
        except Exception as e:
            logger.warning(f"AI analysis failed: {e}")
            return {
                "code_analysis": "AI code analysis unavailable",
                "ai_mitigation": "AI mitigation recommendations unavailable",
                "ast_insights": "AI AST insights unavailable",
                "corrected_code": "AI corrected code unavailable",
                "code_quality_improvements": "Code quality analysis unavailable",
                "safer_coding_alternatives": "Safer coding alternatives unavailable",
                "ast_structure_analysis": "AST structure analysis unavailable",
                "security_best_practices": "Security best practices unavailable",
                "performance_impact": "Performance impact analysis unavailable"
            }
    
    def _parse_analysis_sections(self, response: str) -> Dict[str, str]:
        """Parse the AI response into structured sections."""
        sections = {
            "code_analysis": "",
            "ai_mitigation": "",
            "ast_insights": "",
            "corrected_code": "",
            "code_quality_improvements": "",
            "safer_coding_alternatives": "",
            "ast_structure_analysis": "",
            "security_best_practices": "",
            "performance_impact": ""
        }
        
        # Define section markers
        markers = {
            "## CODE ANALYSIS": "code_analysis",
            "## AI MITIGATION": "ai_mitigation", 
            "## AST INSIGHTS": "ast_insights",
            "## CORRECTED CODE": "corrected_code",
            "## CODE QUALITY IMPROVEMENTS": "code_quality_improvements",
            "## SAFER CODING ALTERNATIVES": "safer_coding_alternatives",
            "## AST STRUCTURE ANALYSIS": "ast_structure_analysis",
            "## SECURITY BEST PRACTICES": "security_best_practices",
            "## PERFORMANCE IMPACT": "performance_impact"
        }
        
        current_section = None
        lines = response.split('\n')
        
        for line in lines:
            line = line.strip()
            
            # Check if this line is a section marker
            section_found = False
            for marker, section_key in markers.items():
                if line.startswith(marker):
                    current_section = section_key
                    section_found = True
                    break
            
            # If not a section marker and we have a current section, add content
            if not section_found and current_section and line:
                if sections[current_section]:
                    sections[current_section] += "\n" + line
                else:
                    sections[current_section] = line
        
        # Provide minimal content for empty sections
        for section_key in sections:
            if not sections[section_key]:
                sections[section_key] = f"AI analysis for {section_key.replace('_', ' ')} unavailable"
        
        return sections
    
    def generate_mitigation(self, vulnerability: str, code_snippet: str, cwe_id: str, language: str, taint_flow: str = "", ast_tree: str = "") -> str:
        """Generate AI-powered mitigation advice (backward compatibility)."""
        analysis = self.generate_comprehensive_analysis(vulnerability, code_snippet, cwe_id, language, taint_flow, ast_tree)
        return analysis.get("ai_mitigation", "Mitigation advice unavailable.")
    
    def _extract_vulnerability_patterns(self, code_snippet: str, cwe_id: str, language: str) -> List[str]:
        """Extract vulnerability patterns from code."""
        patterns = []
        code_lower = code_snippet.lower()
        
        # Common vulnerability patterns
        if "eval" in code_lower or "exec" in code_lower:
            patterns.append("Dynamic Code Execution")
        if "sql" in code_lower or "execute" in code_lower:
            patterns.append("SQL Query Construction")
        if "system" in code_lower or "subprocess" in code_lower:
            patterns.append("System Command Execution")
        if "password" in code_lower or "secret" in code_lower:
            patterns.append("Hardcoded Credentials")
        if "md5" in code_lower or "sha1" in code_lower:
            patterns.append("Weak Cryptography")
        if "request" in code_lower and ("args" in code_lower or "form" in code_lower):
            patterns.append("User Input Processing")
        
        # CWE-specific patterns
        cwe_patterns = {
            "CWE-89": ["SQL Injection", "Database Query"],
            "CWE-78": ["Command Injection", "OS Command"],
            "CWE-79": ["Cross-Site Scripting", "HTML Output"],
            "CWE-95": ["Code Injection", "Dynamic Evaluation"],
            "CWE-798": ["Hardcoded Secrets", "Static Credentials"]
        }
        
        if cwe_id in cwe_patterns:
            patterns.extend(cwe_patterns[cwe_id])
        
        return list(set(patterns))  # Remove duplicates
    
    def _calculate_remediation_priority(self, severity: str, cwe_id: str, taint_result: Dict) -> str:
        """Calculate remediation priority based on multiple factors."""
        if severity == "CRITICAL":
            return "immediate"
        elif severity == "HIGH":
            if taint_result and taint_result.get('is_tainted'):
                return "immediate"
            return "high"
        elif severity == "MEDIUM":
            return "medium"
        else:
            return "low"
    
    def _calculate_complexity_metrics(self, code_snippet: str, language: str) -> Dict[str, int]:
        """Calculate basic code complexity metrics."""
        metrics = {}
        
        try:
            lines = code_snippet.split('\n')
            # Basic cyclomatic complexity (count decision points)
            decision_keywords = ['if', 'elif', 'else', 'for', 'while', 'try', 'except', 'case', 'switch']
            cyclomatic = 1  # Base complexity
            
            for line in lines:
                line_lower = line.lower().strip()
                for keyword in decision_keywords:
                    if keyword in line_lower:
                        cyclomatic += 1
            
            metrics['cyclomatic_complexity'] = min(cyclomatic, 20)  # Cap at 20
            
            # Cognitive complexity (simplified)
            cognitive = len([line for line in lines if any(kw in line.lower() for kw in ['if', 'for', 'while'])])
            metrics['cognitive_complexity'] = min(cognitive, 15)  # Cap at 15
            
            # Maintainability index (simplified)
            loc = len([line for line in lines if line.strip()])
            maintainability = max(0, 100 - (cyclomatic * 2) - (loc // 10))
            metrics['maintainability_index'] = maintainability
            
        except Exception:
            metrics = {
                'cyclomatic_complexity': 1,
                'cognitive_complexity': 1,
                'maintainability_index': 85
            }
        
        return metrics
    
    def _check_compliance_violations(self, cwe_id: str, language: str) -> List[str]:
        """Check for compliance violations based on CWE and language."""
        violations = []
        
        # OWASP Top 10 mappings
        owasp_mappings = {
            "CWE-89": "OWASP A03:2021 - Injection",
            "CWE-78": "OWASP A03:2021 - Injection", 
            "CWE-79": "OWASP A03:2021 - Injection",
            "CWE-95": "OWASP A03:2021 - Injection",
            "CWE-798": "OWASP A07:2021 - Identification and Authentication Failures",
            "CWE-327": "OWASP A02:2021 - Cryptographic Failures"
        }
        
        if cwe_id in owasp_mappings:
            violations.append(owasp_mappings[cwe_id])
        
        # Add compliance standards
        if cwe_id in ["CWE-89", "CWE-78", "CWE-79"]:
            violations.append("PCI DSS Requirement 6.5")
        
        if cwe_id in ["CWE-798", "CWE-327"]:
            violations.append("SOC 2 Type II Controls")
        
        return violations
    
    def _assess_business_impact(self, cwe_id: str, severity: str) -> str:
        """Assess business impact of the vulnerability."""
        impact_map = {
            "CWE-89": "Data breach risk, potential data loss, regulatory compliance violations",
            "CWE-78": "System compromise, unauthorized access, potential data exfiltration",
            "CWE-79": "User session hijacking, defacement, malicious content injection",
            "CWE-95": "Complete system compromise, arbitrary code execution, data manipulation",
            "CWE-798": "Unauthorized access, credential compromise, system infiltration",
            "CWE-327": "Data exposure, cryptographic attacks, compliance violations"
        }
        
        base_impact = impact_map.get(cwe_id, "Security risk with potential business disruption")
        
        if severity == "CRITICAL":
            return f"HIGH BUSINESS IMPACT: {base_impact}. Immediate remediation required to prevent significant business disruption."
        elif severity == "HIGH":
            return f"MODERATE BUSINESS IMPACT: {base_impact}. Prioritize remediation to minimize business risk."
        else:
            return f"LOW TO MODERATE BUSINESS IMPACT: {base_impact}. Address as part of regular security maintenance."



# ----------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="FOSS-CHERUB v2.0 - Multi-language Taint Tracking Scanner")
    parser.add_argument("--target", required=True, help="Path to scan")

    parser.add_argument("--model-path", required=True, help="Path to Qwen model")
    parser.add_argument("--out", default=None, help="Output CSV")

    args = parser.parse_args()

    if not os.path.exists(args.target):
        raise SystemExit(f"Target does not exist: {args.target}")

    scanner = FOSSCHERUBScanner(None, args.model_path)
    df = scanner.scan_path(args.target)

    if df.empty:
        print("✅ No vulnerabilities found (or all were false positives)")
        return

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_file = args.out or f"foss_cherub_results_{ts}.csv"
    df.to_csv(out_file, index=False)
    print(f"\n✅ Scan complete. Results: {out_file}\n")


if __name__ == "__main__":
    main()
