# =============================================================================
#  Nemesis Scanner 4.2.1 - Copyright (c) 2026 Erfan Nahidi
#  Author: Erfan Nahidi | https://github.com/ErfanNahidi/Nemesis-Scanner
#  Personal project of Erfan Nahidi. All rights reserved.
#  Do not remove this notice. Redistribution without written permission
#  from the author is prohibited. See LICENSE for terms.
# =============================================================================
"""The correlation pipeline must persist classification and risk prioritization."""
import asyncio
import unittest
from unittest import mock

from core.core import NemesisScanner
from core.vulnerability.matching import CONFIRMED, build_cpe_23


def _service():
    return {
        "name": "http",
        "product": "httpd",
        "version": "1.0",
        "proto": "tcp",
        "port": 80,
        "script": {},
    }


def _classified_finding():
    return {
        "cve": "CVE-2024-0001",
        "description": "test product",
        "cvss_score": 7.5,
        "severity": "HIGH",
        "classification": CONFIRMED,
        "confidence": 0.9,
        "_cpe_references": [{
            "cpe": build_cpe_23("apache", "http_server", "1.0"),
            "vulnerable": True,
        }],
        "_version_ranges": [],
    }


class TestNmapUdpHandling(unittest.TestCase):
    def _scanner(self):
        return NemesisScanner(target="127.0.0.1", scan_mode="quick", vuln_check=True)

    def test_non_root_skips_udp_but_keeps_tcp(self):
        scanner = self._scanner()
        with mock.patch("core.core._is_root", return_value=False):
            arguments = scanner._nmap_arguments()
        self.assertNotIn("-sU", arguments)
        self.assertNotIn("U:", arguments)
        self.assertIn("-p T:", arguments)
        self.assertTrue(any("UDP" in note for note in scanner._scan_notes))

    def test_root_scans_udp(self):
        scanner = self._scanner()
        with mock.patch("core.core._is_root", return_value=True):
            arguments = scanner._nmap_arguments()
        self.assertIn("-sU", arguments)
        self.assertIn("U:", arguments)


class TestCorrelateClassification(unittest.TestCase):
    def test_correlate_cves_assigns_classified_copy(self):
        scanner = object.__new__(NemesisScanner)
        scanner._cve_cache = {}
        scanner.vuln_check = False
        scanner.vuln_source = "offline"
        scanner.vulners_api_key = None
        scanner.get_static_vulns = lambda service: [{
            "cve": "CVE-2024-0001",
            "description": "test product",
            "cvss_score": 7.5,
            "severity": "HIGH",
        }]
        scanner._script_findings = lambda service: []
        scanner._dedupe_findings = lambda findings: list(findings)
        scanner._annotate_finding = lambda finding, service: finding

        with mock.patch(
            "core.core.classify_finding",
            side_effect=lambda finding, *args, **kwargs: {
                **finding,
                "classification": CONFIRMED,
                "classification_reason": "test",
            },
        ):
            result = asyncio.run(scanner._correlate_cves(_service()))

        self.assertTrue(result)
        self.assertEqual(result[0]["classification"], CONFIRMED)
        self.assertEqual(result[0]["classification_reason"], "test")

    def test_correlate_all_prioritizes_unique_findings(self):
        class FakeScanner(NemesisScanner):
            vuln_check = False
            vuln_source = "offline"

            async def correlate_vulns(self, services):
                return {"tcp/80 http": [_classified_finding()]}

        scanner = FakeScanner.__new__(FakeScanner)
        _, unique, _ = asyncio.run(scanner._correlate_all(["tcp/80 http"]))
        self.assertTrue(unique)
        self.assertIn("risk_score", unique[0])
        self.assertTrue(unique[0].get("risk_factors"))


if __name__ == "__main__":
    unittest.main()