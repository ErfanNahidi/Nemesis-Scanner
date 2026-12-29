# =============================================================================
#  Nemesis Scanner 4.2.1 - Copyright (c) 2026 Erfan Nahidi
#  Author: Erfan Nahidi | https://github.com/ErfanNahidi/Nemesis-Scanner
#  Personal project of Erfan Nahidi. All rights reserved.
#  Do not remove this notice. Redistribution without written permission
#  from the author is prohibited. See LICENSE for terms.
# =============================================================================
"""The on-disk NVD cache must retain raw CPE/range evidence for reloads."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core.vulnerability import online


class TestNvdCacheRoundTrip(unittest.TestCase):
    def _range_only_finding(self):
        # No CPE references: this finding is kept and filtered purely by its
        # version ranges. A finalized cache entry would drop those ranges.
        return {
            "cve": "CVE-2024-0002",
            "description": "Test product range vulnerability",
            "cvss_score": 7.5,
            "severity": "HIGH",
            "_cpe_references": [],
            "_version_ranges": [{
                "versionStartIncluding": "1.0",
                "versionEndExcluding": "2.0",
            }],
        }

    def test_cache_preserves_version_ranges_for_reload(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_path = Path(tmp) / "nvd.json"
            finding = self._range_only_finding()
            with mock.patch.object(online, "fetch_nvd_cpe", return_value=[finding]):
                first = online.lookup_nvd_vulnerabilities(
                    "apache", "httpd", "1.5", online=True, cache_path=cache_path
                )
            self.assertEqual([item.get("cve") for item in first], ["CVE-2024-0002"])

            with mock.patch.object(
                online, "fetch_nvd_cpe", side_effect=AssertionError("should not fetch")
            ):
                second = online.lookup_nvd_vulnerabilities(
                    "apache", "httpd", "1.5", online=False, cache_path=cache_path
                )
            self.assertEqual([item.get("cve") for item in second], ["CVE-2024-0002"])


if __name__ == "__main__":
    unittest.main()