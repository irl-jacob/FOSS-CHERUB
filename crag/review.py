# crag/review.py - LLM review composition
#
# Composes scanner evidence + retrieved context + citations into an LLM
# review prompt, parses the verdict, and maintains the distinction between:
#   - Scanner evidence (Semgrep/AST/taint)
#   - Retrieved repository context (with citations)
#   - LLM conclusions
#   - Independently verified findings
#
# A generated summary is NEVER treated as proof of a security vulnerability.

import re
from typing import Any, Dict, List, Optional

from crag.db import CRAGDatabase
from crag.llm.providers import ChatModel, create_chat_model
from crag.refinement.context_refiner import ContextRefiner
from crag.security import redact_snippet, sanitize_for_telemetry


class Reviewer:
    """LLM reviewer that composes findings with retrieved context."""

    def __init__(
        self,
        db: CRAGDatabase,
        chat_model: Optional[ChatModel] = None,
        refiner: Optional[ContextRefiner] = None,
    ):
        self.db = db
        self.chat_model = chat_model
        self.refiner = refiner or ContextRefiner()

    # ------------------------------------------------------------------
    # Main review entry point
    # ------------------------------------------------------------------
    def review(
        self,
        finding: Dict[str, Any],
        context: List[Dict[str, Any]],
        repository_id: str,
        *,
        instructions: str = "",
    ) -> Dict[str, Any]:
        """Review a finding with retrieved context."""
        # Redact secrets from finding snippet before sending to model
        safe_snippet = redact_snippet(finding.get("code_snippet", ""))

        # Compose prompt
        prompt = self._compose_prompt(finding, safe_snippet, context, instructions=instructions)

        # Get LLM verdict
        import asyncio

        try:
            if self.chat_model is None:
                self.chat_model = create_chat_model()
            llm_response = asyncio.run(
                self.chat_model.complete(
                    [{"role": "user", "content": prompt}],
                    temperature=0.1,
                    max_tokens=1500,
                )
            )
        except Exception as e:
            return {
                "verdict": "error",
                "confidence": 0.0,
                "reasoning": f"LLM review failed: {str(e)}",
                "evidence_citations": [],
                "is_supported_by_evidence": False,
                "scanner_evidence": finding,
                "retrieved_context": context,
                "llm_conclusion": None,
            }

        # Parse LLM response
        parsed = self._parse_response(llm_response)

        citations = []
        for citation in parsed.get("evidence_citations", []):
            match = re.fullmatch(r"(.+):([1-9][0-9]*)(?:-([1-9][0-9]*))?", citation)
            if match:
                path, first, last = match.group(1), int(match.group(2)), int(match.group(3) or match.group(2))
                if any(c["path"] == path and c["start_line"] <= first <= last <= c["end_line"]
                       for c in context) and citation not in citations:
                    citations.append(citation)

        # Build result — maintain distinction between evidence types
        result = {
            "verdict": parsed.get("verdict", "uncertain"),
            "confidence": parsed.get("confidence", 0.0),
            "reasoning": parsed.get("reasoning", ""),
            "evidence_citations": citations,
            "is_supported_by_evidence": False,
            # Scanner evidence (separate from LLM conclusion)
            "scanner_evidence": {
                "cwe_id": finding.get("cwe_id", ""),
                "severity": finding.get("severity", ""),
                "source": finding.get("source", ""),
                "code_snippet": safe_snippet,
                "taint_flow": finding.get("taint_flow", ""),
            },
            # Retrieved context (with citations)
            "retrieved_context": context,
            # LLM conclusion (clearly labeled as LLM-generated, not proof)
            "llm_conclusion": parsed.get("conclusion", ""),
            "llm_confidence": parsed.get("confidence", 0.0),
            # Verification status
            "verification_status": "unverified",
        }

        return result

    # ------------------------------------------------------------------
    # Prompt composition
    # ------------------------------------------------------------------
    def _compose_prompt(
        self,
        finding: Dict[str, Any],
        safe_snippet: str,
        context: List[Dict[str, Any]],
        *,
        instructions: str = "",
    ) -> str:
        """Compose the LLM review prompt.

        Scanner evidence, retrieved context, and instructions are clearly
        separated. The LLM is instructed to cite evidence_ids and not treat
        generated summaries as proof.
        """
        parts = []

        parts.append("You are an expert security code reviewer.")
        parts.append("")
        parts.append("## TASK")
        parts.append(
            "Review the following security finding and determine whether it is a "
            "genuine, actionable vulnerability or a false positive."
        )
        parts.append("")

        parts.append("## SCANNER EVIDENCE")
        parts.append(f"CWE: {finding.get('cwe_id', 'N/A')}")
        parts.append(f"Severity: {finding.get('severity', 'N/A')}")
        parts.append(f"Source: {finding.get('source', 'N/A')}")
        parts.append(f"File: {finding.get('file_path', 'N/A')}:{finding.get('line_number', 'N/A')}")
        parts.append("")
        parts.append("Vulnerable code snippet:")
        parts.append("```")
        parts.append(safe_snippet)
        parts.append("```")
        if finding.get("taint_flow"):
            parts.append("")
            parts.append("Taint flow:")
            parts.append(finding["taint_flow"])
        parts.append("")

        parts.append("## RETRIEVED REPOSITORY CONTEXT")
        parts.append(
            "The following code units were retrieved from the repository as "
            "potentially relevant context. Each includes source evidence with "
            "file path and line numbers. Use this to verify the finding."
        )
        parts.append("")

        if not context:
            parts.append(
                "No repository context was retrieved. Review the finding based "
                "on scanner evidence only, and flag as unverified if unsure."
            )
        else:
            for i, chunk in enumerate(context):
                parts.append(f"### Context {i+1}")
                parts.append(f"File: {chunk['path']}:{chunk['start_line']}-{chunk['end_line']}")
                parts.append(f"Unit: {chunk['unit_type']} {chunk['name'] or ''}")
                parts.append(f"Selection reasons: {', '.join(chunk['selection_reasons'])}")
                parts.append(f"Source: {chunk['source_path']}")
                parts.append("Code:")
                parts.append("```")
                parts.append(chunk["source_evidence"]["content"])
                parts.append("```")
                parts.append("")

        parts.append("## INSTRUCTIONS")
        parts.append(
            "1. Determine if the finding is a genuine vulnerability or false positive."
        )
        parts.append(
            "2. Cite only exact file:line references present in the supplied repository context."
        )
        parts.append(
            "3. A generated summary is NOT proof of a vulnerability. Base your "
            "conclusion on verifiable evidence from the scanner and retrieved code."
        )
        parts.append(
            "4. If the retrieved context does not confirm the finding, mark it "
            "as uncertain/unverified."
        )
        parts.append("")
        parts.append("## OUTPUT FORMAT")
        parts.append(
            "Respond with the following sections: VERDICT, CONFIDENCE, "
            "REASONING, EVIDENCE_CITATIONS, CONCLUSION"
        )
        parts.append("")
        parts.append("VERDICT: vulnerable / false_positive / uncertain")
        parts.append("CONFIDENCE: 0.0 to 1.0")
        parts.append("REASONING: <your analysis>")
        parts.append("EVIDENCE_CITATIONS: <comma-separated file:line refs>")
        parts.append("CONCLUSION: <one-sentence conclusion>")
        parts.append("Every model conclusion is an unverified suggestion for human review.")
        if instructions.strip():
            parts.append("")
            parts.append("## REVIEW INSTRUCTIONS")
            parts.append(instructions.strip())

        return "\n".join(parts)

    # ------------------------------------------------------------------
    # Response parsing
    # ------------------------------------------------------------------
    def _parse_response(self, response: str) -> Dict[str, Any]:
        """Parse the LLM response into structured fields."""
        result = {
            "verdict": "uncertain",
            "confidence": 0.0,
            "reasoning": "",
            "evidence_citations": [],
            "conclusion": "",
            "is_supported_by_evidence": False,
        }

        lines = response.split("\n")
        current_section = None

        for line in lines:
            line = line.strip()
            if not line:
                continue

            if line.upper().startswith("VERDICT:"):
                result["verdict"] = line.split(":", 1)[1].strip().lower()
            elif line.upper().startswith("CONFIDENCE:"):
                try:
                    result["confidence"] = float(
                        line.split(":", 1)[1].strip()
                    )
                except ValueError:
                    result["confidence"] = 0.0
            elif line.upper().startswith("REASONING:"):
                current_section = "reasoning"
                result["reasoning"] = line.split(":", 1)[1].strip()
            elif line.upper().startswith("EVIDENCE_CITATIONS:"):
                citations_str = line.split(":", 1)[1].strip()
                result["evidence_citations"] = [
                    c.strip() for c in citations_str.split(",") if c.strip()
                ]
            elif line.upper().startswith("CONCLUSION:"):
                current_section = "conclusion"
                result["conclusion"] = line.split(":", 1)[1].strip()
            elif line.upper().startswith("SUPPORTED_BY_EVIDENCE:"):
                val = line.split(":", 1)[1].strip().lower()
                result["is_supported_by_evidence"] = val in ("true", "yes", "1")
            elif current_section == "reasoning" and line:
                result["reasoning"] += " " + line
            elif current_section == "conclusion" and line:
                result["conclusion"] += " " + line

        if result["verdict"] not in ("vulnerable", "false_positive", "uncertain"):
            result.update(verdict="uncertain", confidence=0.0, is_supported_by_evidence=False)
        if not result["reasoning"]:
            result.update(verdict="uncertain", confidence=0.0, is_supported_by_evidence=False,
                          reasoning="Model response did not provide review reasoning.")
        return result


__all__ = ["Reviewer"]
