"""Unit tests for offline CWE glossary and MITRE/NVD/OSV advisory lookup."""

import unittest
from unittest.mock import MagicMock, patch

from app.services.advisory_lookup import (
    AdvisoryLookupService,
    is_valid_cve_id,
    normalize_cwe_id,
)
from crag.db import CRAGDatabase


class TestAdvisoryLookup(unittest.TestCase):
    def test_id_normalization_and_validation(self):
        self.assertEqual(normalize_cwe_id("cwe-89: SQL Injection"), "CWE-89")
        self.assertIsNone(normalize_cwe_id("CWE-0"))
        self.assertIsNone(normalize_cwe_id("not-a-cwe"))
        self.assertTrue(is_valid_cve_id("CVE-2024-12345"))
        self.assertFalse(is_valid_cve_id("CVE-2024-99"))

    def test_offline_glossary_covers_common_cwes_without_network(self):
        svc = AdvisoryLookupService(enable_network=False)
        with patch("app.services.advisory_lookup.requests.get", side_effect=AssertionError("no network")):
            for cwe in ("CWE-78", "CWE-79", "CWE-89", "CWE-94", "CWE-95", "CWE-120", "CWE-134", "CWE-284", "CWE-295", "CWE-502", "CWE-798"):
                info = svc.get_cwe_info(cwe)
                self.assertIsNotNone(info)
                self.assertEqual(info.source, "bundled_glossary")
                self.assertTrue(info.one_line_summary)
                self.assertEqual(info.example_cves, [])

    def test_mitre_nvd_fetch_caches_in_sqlite(self):
        mitre_resp = MagicMock()
        mitre_resp.raise_for_status.return_value = None
        mitre_resp.json.return_value = {
            "Weaknesses": [
                {
                    "Name": "SQL Injection",
                    "ObservedExamples": {
                        "ObservedExample": [
                            {
                                "Reference": "CVE-2023-12345",
                                "Description": "Real public example",
                                "Link": "https://nvd.nist.gov/vuln/detail/CVE-2023-12345",
                            },
                            {
                                "Reference": "INVALID-ID",
                                "Description": "Should be ignored",
                            },
                        ]
                    },
                }
            ]
        }
        nvd_resp = MagicMock()
        nvd_resp.raise_for_status.return_value = None
        nvd_resp.json.return_value = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2024-54321",
                        "descriptions": [{"lang": "en", "value": "Another public SQLi example."}],
                    }
                }
            ]
        }

        with CRAGDatabase(":memory:") as db:
            svc = AdvisoryLookupService(db=db, enable_network=True, nvd_api_key="test-key")
            with patch("app.services.advisory_lookup.requests.get", side_effect=[mitre_resp, nvd_resp]) as get_mock:
                info = svc.get_cwe_info("CWE-89")
                self.assertEqual(info.source, "mitre_cwe_api")
                self.assertEqual([e.cve_id for e in info.example_cves], ["CVE-2023-12345", "CVE-2024-54321"])
                self.assertEqual(get_mock.call_count, 2)
                # Second call should serve entirely from SQLite cache without HTTP.
                cached = svc.get_cwe_info("CWE-89")
                self.assertEqual(get_mock.call_count, 2)
                self.assertEqual([e.cve_id for e in cached.example_cves], ["CVE-2023-12345", "CVE-2024-54321"])


if __name__ == "__main__":
    unittest.main()
