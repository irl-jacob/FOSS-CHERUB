import unittest
from unittest.mock import patch
from scanner.foss_scanner import FOSSCHERUBScanner


class TestCVEIntegrity(unittest.TestCase):
    def test_scanner_does_not_invent_cve_for_cwe(self):
        scanner = object.__new__(FOSSCHERUBScanner)
        self.assertEqual(scanner.query_cve_database("CWE-89", "python"), [])
        self.assertIsNone(scanner._get_mock_cve("CWE-89") if hasattr(scanner, "_get_mock_cve") else None)
