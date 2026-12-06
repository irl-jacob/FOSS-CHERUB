# crag/retrieval/queries.py - Query construction from diffs and findings
#
# Builds retrieval queries for the independent paths.
# Queries are constructed ONLY from diff hunks and finding metadata
# (CWE, message, snippet identifiers) — never from raw repo upload.

import re
from typing import List, Optional


class QueryBuilder:
    """Constructs retrieval queries from diff hunks and findings."""

    @staticmethod
    def from_diff(
        diff_text: str,
        max_terms: int = 30,
    ) -> str:
        """Build a query from a unified diff.

        Extracts:
        - Added/removed lines (the actual code changes)
        - Function names in changed hunks
        - File paths
        """
        terms: List[str] = []

        # Extract added lines (+ prefix, not +++)
        for line in diff_text.splitlines():
            if line.startswith("+") and not line.startswith("+++"):
                code = line[1:].strip()
                if code:
                    terms.extend(QueryBuilder._extract_identifiers(code))

        # Extract function/method definitions from diff context
        func_pattern = re.findall(
            r"(?:def|function|class|func)\s+([A-Za-z_][A-Za-z0-9_]*)",
            diff_text,
        )
        terms.extend(func_pattern)

        # Extract variable assignments
        assign_pattern = re.findall(
            r"([A-Za-z_][A-Za-z0-9_]*)\s*=", diff_text
        )
        terms.extend(assign_pattern)

        return QueryBuilder._dedupe(terms)[:max_terms]

    @staticmethod
    def from_finding(
        cwe_id: Optional[str],
        message: str,
        code_snippet: str,
        taint_flow: Optional[str] = None,
        max_terms: int = 30,
    ) -> str:
        """Build a query from a scanner finding.

        Extracts:
        - CWE ID (e.g., CWE-89)
        - Finding message terms
        - Code snippet identifiers (function names, variables)
        - Taint flow source/sink names
        """
        terms: List[str] = []

        # CWE term
        if cwe_id:
            terms.append(cwe_id)

        # Message terms
        terms.extend(QueryBuilder._extract_terms(message))

        # Snippet identifiers
        terms.extend(QueryBuilder._extract_identifiers(code_snippet))

        # Taint flow identifiers
        if taint_flow:
            terms.extend(QueryBuilder._extract_identifiers(taint_flow))

        return QueryBuilder._dedupe(terms)[:max_terms]

    @staticmethod
    def _extract_terms(text: str) -> List[str]:
        """Extract significant terms from free text."""
        tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", text)
        stop = {
            "the", "and", "or", "for", "with", "this", "that", "is", "are",
            "was", "were", "be", "been", "being", "have", "has", "had",
            "do", "does", "did", "will", "would", "could", "should",
            "may", "might", "must", "can", "a", "an", "in", "on", "at",
            "to", "from", "by", "of", "as", "it", "its", "or", "not",
        }
        return [t for t in tokens if len(t) >= 3 and t.lower() not in stop]

    @staticmethod
    def _extract_identifiers(code: str) -> List[str]:
        """Extract code identifiers (function names, variables, types)."""
        # Match identifiers: function defs, variable names, property access
        patterns = [
            r"(?:def|function|class|func|async\s+def)\s+([A-Za-z_][A-Za-z0-9_]*)",
            r"([A-Za-z_][A-Za-z0-9_]*)\s*[:=]",  # assignments / typed params
            r"\.([A-Za-z_][A-Za-z0-9_]*)\s*\(",  # method calls obj.method()
            r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(",   # function calls func()
        ]
        terms: List[str] = []
        for pattern in patterns:
            terms.extend(re.findall(pattern, code))
        return terms

    @staticmethod
    def _dedupe(terms: List[str]) -> List[str]:
        """Deduplicate while preserving order."""
        seen = set()
        unique = []
        for t in terms:
            if t and t not in seen:
                seen.add(t)
                unique.append(t)
        return unique

    @staticmethod
    def join_terms(terms: List[str], separator: str = " ") -> str:
        """Join terms into a single query string."""
        return separator.join(terms)


__all__ = ["QueryBuilder"]
