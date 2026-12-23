import tempfile
import unittest
from pathlib import Path
from app.services.correction_service import CorrectionService


class TestCorrectionService(unittest.TestCase):
    def test_preview_apply_and_stale_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.py"
            path.write_text("value = unsafe()\n")
            service = CorrectionService(directory)
            preview = service.preview("sample.py", "unsafe()", "safe()")
            self.assertIn("+value = safe()", preview.diff)
            self.assertEqual(path.read_text(), "value = unsafe()\n")
            path.write_text("value = changed()\n")
            with self.assertRaisesRegex(ValueError, "changed since preview"):
                service.apply(preview)
            path.write_text("value = unsafe()\n")
            service.apply(preview)
            self.assertEqual(path.read_text(), "value = safe()\n")
            service.undo(preview)
            self.assertEqual(path.read_text(), "value = unsafe()\n")
            with self.assertRaisesRegex(ValueError, "Invalid Python"):
                service.preview("sample.py", "unsafe()", "(")

    def test_ambiguous_snippet_and_escape_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "sample.py").write_text("bad()\nbad()\n")
            service = CorrectionService(directory)
            with self.assertRaisesRegex(ValueError, "exactly once"):
                service.preview("sample.py", "bad()", "good()")
            with self.assertRaises(ValueError):
                service.preview("../../etc/passwd", "root", "other")
