"""Unit tests for post-scan LLM vulnerability verification and zero-fabrication guardrails."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, MagicMock

from app.services.verification_service import VerificationService
from crag.llm.providers import LLMResponse


class TestVerificationService(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        (self.repo / "app.py").write_text(
            "def get_user(cursor, uid):\n"
            "    sql = f'SELECT * FROM users WHERE id = {uid}'\n"
            "    return cursor.execute(sql)\n",
            encoding="utf-8",
        )
        self.finding = {
            "id": "f-1",
            "file_path": "app.py",
            "line_number": 2,
            "cwe_id": "CWE-89",
            "severity": "HIGH",
            "code_snippet": "sql = f'SELECT * FROM users WHERE id = {uid}'",
        }

    def tearDown(self):
        self.temp.cleanup()

    def _model_returning(self, response: LLMResponse) -> MagicMock:
        model = MagicMock()
        model.complete_structured = AsyncMock(return_value=response)
        return model

    def test_valid_response_keeps_unverified_status_and_filters_hallucinated_lines(self):
        payload = {
            "verdict": "likely_vulnerable",
            "one_line_summary": "User input goes straight into a database query.",
            "why_not_to_use": "Someone could type database commands into the ID box.",
            "suggested_fix_code": "cursor.execute('SELECT * FROM users WHERE id = ?', (uid,))",
            "suggested_fix_steps": ["Use a ? placeholder.", "Pass uid separately."],
            "why_fix_works": "Placeholders treat input as text, never as SQL commands.",
            "evidence_lines": [
                {"path": "app.py", "start_line": 2, "end_line": 3, "role": "flagged_sink"},
                {"path": "app.py", "start_line": 999, "end_line": 1001, "role": "caller_context"},
                {"path": "other.py", "start_line": 1, "end_line": 1, "role": "user_input_source"},
            ],
            "plain_confidence": "high_signal",
            "missing_context": None,
        }
        model = self._model_returning(LLMResponse(content=json.dumps(payload), finish_reason="stop", model="gpt-4.1-mini"))
        svc = VerificationService(str(self.repo), chat_model=model)
        result = svc.verify_finding(self.finding)
        self.assertEqual(result.ai_verdict, "likely_vulnerable")
        self.assertEqual(result.verification_status, "unverified")
        self.assertEqual(result.ai_model_id, "gpt-4.1-mini")
        self.assertEqual(len(result.evidence_lines), 1)
        self.assertEqual(result.evidence_lines[0]["start_line"], 2)

    def test_truncation_and_refusal_fallback_to_needs_human_check(self):
        for resp in (
            LLMResponse(content='{"verdict":"likely_safe"', finish_reason="max_tokens", model="m1"),
            LLMResponse(content="", finish_reason="refusal", refusal="refused", model="m2"),
            LLMResponse(content="not json", finish_reason="stop", model="m3"),
        ):
            svc = VerificationService(str(self.repo), chat_model=self._model_returning(resp))
            result = svc.verify_finding(self.finding)
            self.assertEqual(result.ai_verdict, "needs_human_check")
            self.assertEqual(result.verification_status, "unverified")


if __name__ == "__main__":
    unittest.main()
