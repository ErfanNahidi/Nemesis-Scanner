# =============================================================================
#  Nemesis Scanner 4.2.1 - Copyright (c) 2026 Erfan Nahidi
#  Author: Erfan Nahidi | https://github.com/ErfanNahidi/Nemesis-Scanner
#  Personal project of Erfan Nahidi. All rights reserved.
#  Do not remove this notice. Redistribution without written permission
#  from the author is prohibited. See LICENSE for terms.
# =============================================================================
"""Smoke tests for modules that must be importable by the frozen CLI."""
import unittest

import core.reporting
import core.scan_diff
import core.webintel


class TestModuleImports(unittest.TestCase):
    def test_reporting_imports_and_deduplicates(self):
        findings = core.reporting._unique_findings({"vulnerabilities_unique": []})
        self.assertEqual(findings, [])

    def test_support_modules_import(self):
        self.assertTrue(callable(core.scan_diff.diff_reports))
        self.assertTrue(callable(core.webintel.profile_website))


if __name__ == "__main__":
    unittest.main()