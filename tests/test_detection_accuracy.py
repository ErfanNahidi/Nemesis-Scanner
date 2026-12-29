# =============================================================================
#  Nemesis Scanner 4.2.1 - Copyright (c) 2026 Erfan Nahidi
#  Author: Erfan Nahidi | https://github.com/ErfanNahidi/Nemesis-Scanner
#  Personal project of Erfan Nahidi. All rights reserved.
#  Do not remove this notice. Redistribution without written permission
#  from the author is prohibited. See LICENSE for terms.
# =============================================================================
"""Regression and accuracy tests for the detection engine.

The real-world findings from the 192.168.178.1 assessment are encoded as
mandatory cases (dnsmasq 2.71 vs 2.86 CVEs, SigRed/product mismatch, lighttpd
1.4.35 vs CVE-2025-12642, cross-port duplicates, KEV attribution, and
observation vs vulnerability counting).

The accuracy metrics below are computed from a small, explicitly labeled
dataset at runtime. They are not external benchmark numbers; the dataset is
tiny and synthetic, so they demonstrate pipeline behavior rather than
population-level precision/recall.
"""
import unittest
from unittest import mock

from core.vulnerability import online
from core.vulnerability.cpe import (
    _version_compare,
    build_cpe_23,
    cpe_match_from_service,
    findings_for_version,
)
from core.vulnerability.matching import (
    CLASSIFICATION_LABELS,
    classify_finding,
    compare_versions,
    extract_version,
    findings_for_version as matching_findings_for_version,
    index_unique_findings,
    parse_cpe_23,
    prioritize_finding,
    version_affected,
)
from core.vulnerability.offline import lookup_local_vulnerabilities
from core.webintel import _normalize_target, http_get, ip_geolocation, profile_website
from core.reporting import _split_findings, _unique_findings


def ref(cpe: str, vulnerable: bool = True, **bounds) -> dict:
    return {"cpe": cpe, "vulnerable": vulnerable, **bounds}


def nvd_finding(cve: str, references, ranges=None, severity="HIGH") -> dict:
    return {
        "cve": cve,
        "description": f"{cve} synthetic regression case",
        "severity": severity,
        "_cpe_references": list(references),
        "_version_ranges": list(ranges or []),
    }


def annotated(cve: str, product: str, version: str, vendor: str = "", **extra) -> dict:
    finding = {
        "cve": cve,
        "description": f"{cve} affects {product} {version}",
        "severity": "HIGH",
        "product": product,
        "version": version,
        "vendor": vendor,
    }
    finding.update(extra)
    return finding


class VersionComparisonTests(unittest.TestCase):
    def test_numeric_and_boundary_ordering(self):
        self.assertLess(compare_versions("2.4.49", "2.4.50"), 0)
        self.assertGreater(compare_versions("10.0", "9.9"), 0)
        self.assertEqual(compare_versions("1.0", "1.0.0"), 0)
        self.assertEqual(_version_compare("2.71", "2.71.0"), 0)

    def test_prerelease_and_vendor_patch_suffix(self):
        self.assertLess(compare_versions("1.2.3-rc1", "1.2.3"), 0)
        self.assertGreater(compare_versions("8.9p1", "8.9"), 0)
        self.assertIsNone(compare_versions("unknown", "1.0"))

    def test_extract_version_handles_noise(self):
        self.assertEqual(extract_version("v2.4.49"), "2.4.49")
        self.assertEqual(extract_version("8.9p1"), "8.9.1")
        self.assertIsNone(extract_version("unknown"))


class CPEValidationTests(unittest.TestCase):
    def test_cpe_uri_is_valid_13_component_2_3(self):
        cpe = cpe_match_from_service("http", "Apache httpd", "2.4.49")
        self.assertEqual(cpe.count(":"), 12)
        parsed = parse_cpe_23(cpe)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["vendor"], "apache")
        self.assertEqual(parsed["product"], "http_server")
        self.assertEqual(parsed["version"], "2.4.49")

    def test_unmappable_product_returns_none(self):
        self.assertIsNone(cpe_match_from_service("unknown-svc", " WeirdProduct 1.2 ", "1.2"))

    def test_product_identity_is_required(self):
        cpe = build_cpe_23("thekelleys", "dnsmasq", "2.71")
        parsed = parse_cpe_23(cpe)
        self.assertEqual(parsed["vendor"], "thekelleys")
        self.assertEqual(parsed["product"], "dnsmasq")


class UnparseableBoundsTests(unittest.TestCase):
    def _finding(self, **bounds):
        return {
            "cve": "CVE-2024-0001",
            "description": "test product",
            "cvss_score": 7.5,
            "severity": "HIGH",
            "_cpe_references": [{
                "cpe": build_cpe_23("vendor", "product", "*"),
                "vulnerable": True,
                **bounds,
            }],
        }

    def test_unparseable_upper_bound_is_undecidable(self):
        finding = self._finding(versionEndExcluding="not-a-version")
        affected, reason = version_affected(finding, "1.0", "vendor", "product")
        self.assertIsNone(affected)
        self.assertIn("incomplete", reason.lower())
        self.assertEqual(findings_for_version([finding], "1.0", "vendor", "product"), [])

    def test_wildcard_only_bound_is_undecidable(self):
        finding = self._finding(versionEndExcluding="*")
        self.assertIsNone(version_affected(finding, "1.0", "vendor", "product")[0])

    def test_valid_bound_still_decides(self):
        finding = self._finding(
            versionStartIncluding="1.0", versionEndExcluding="2.0"
        )
        self.assertTrue(version_affected(finding, "1.5", "vendor", "product")[0])
        self.assertFalse(version_affected(finding, "2.5", "vendor", "product")[0])


class CaseADnsmasqVersionRegressionTests(unittest.TestCase):
    def setUp(self):
        self.cve = "CVE-2021-45951"
        self.finding = nvd_finding(
            self.cve,
            [ref(build_cpe_23("thekelleys", "dnsmasq", "2.80"),
                 versionStartIncluding="2.80", versionEndExcluding="2.87")],
        )

    def test_271_is_not_affected_by_280_286_range(self):
        affected, reason = version_affected(self.finding, "2.71", "thekelleys", "dnsmasq")
        self.assertFalse(affected)
        self.assertIn("excluded", reason)

    def test_285_is_affected_and_287_is_not(self):
        self.assertTrue(version_affected(self.finding, "2.85", "thekelleys", "dnsmasq")[0])
        self.assertFalse(version_affected(self.finding, "2.87", "thekelleys", "dnsmasq")[0])

    def test_filter_removes_271_keeps_285(self):
        self.assertEqual(
            findings_for_version([self.finding], "2.71", "thekelleys", "dnsmasq"), []
        )
        self.assertEqual(
            len(findings_for_version([self.finding], "2.85", "thekelleys", "dnsmasq")), 1
        )

    def test_explicit_non_vulnerable_cpe_excludes_version(self):
        excluded = nvd_finding(
            "CVE-2021-45952",
            [
                ref(build_cpe_23("thekelleys", "dnsmasq", "2.86"), vulnerable=False),
                ref(build_cpe_23("thekelleys", "dnsmasq", "2.80"),
                    versionStartIncluding="2.80", versionEndExcluding="2.87"),
            ],
        )
        self.assertFalse(version_affected(excluded, "2.86", "thekelleys", "dnsmasq")[0])
        self.assertTrue(version_affected(excluded, "2.85", "thekelleys", "dnsmasq")[0])


class CaseBSigRedProductRegressionTests(unittest.TestCase):
    def setUp(self):
        self.sigred = nvd_finding(
            "CVE-2020-1350",
            [ref(build_cpe_23("microsoft", "dns_server", "*"))],
        )

    def test_sigred_not_associated_with_dnsmasq(self):
        affected, reason = version_affected(self.sigred, "2.71", "thekelleys", "dnsmasq")
        self.assertFalse(affected)
        self.assertIn("does not name", reason)

    def test_sigred_associated_with_microsoft_dns(self):
        self.assertTrue(version_affected(self.sigred, "2.71", "microsoft", "dns_server")[0])

    def test_static_database_does_not_attach_sigred_to_dnsmasq(self):
        findings = lookup_local_vulnerabilities("dnsmasq", "dnsmasq", "2.71")
        self.assertNotIn("CVE-2020-1350", [f["cve"] for f in findings])

    def test_static_database_attaches_sigred_only_to_microsoft_dns(self):
        findings = lookup_local_vulnerabilities("dns", "Microsoft DNS Server", "2.71")
        self.assertIn("CVE-2020-1350", [f["cve"] for f in findings])
        self.assertTrue(all(f["classification"] in {"possible", "confirmed"} for f in findings))


class CaseCLighttpdVersionRegressionTests(unittest.TestCase):
    def setUp(self):
        self.cve = "CVE-2025-12642"
        self.finding = nvd_finding(
            self.cve,
            [ref(build_cpe_23("lighttpd", "lighttpd", "1.4.80"),
                 versionStartIncluding="1.4.80")],
        )

    def test_1435_not_reported_for_1480_cve(self):
        self.assertFalse(version_affected(self.finding, "1.4.35", "lighttpd", "lighttpd")[0])
        self.assertEqual(findings_for_version([self.finding], "1.4.35", "lighttpd", "lighttpd"), [])

    def test_1480_is_affected(self):
        self.assertTrue(version_affected(self.finding, "1.4.80", "lighttpd", "lighttpd")[0])

    def test_unverifiable_keyword_finding_is_dropped(self):
        vague = {"cve": "CVE-2025-99999", "description": "lighttpd issue",
                 "_cpe_references": [], "_version_ranges": []}
        self.assertEqual(findings_for_version([vague], "1.4.35", "lighttpd", "lighttpd"), [])

    def test_keyword_result_with_product_evidence_is_kept_as_likely(self):
        keyword = nvd_finding(
            "CVE-2025-88888",
            [ref(build_cpe_23("lighttpd", "lighttpd", "1.4.80"),
                 versionStartIncluding="1.4.80")],
        )
        kept = matching_findings_for_version(
            [keyword], "1.4.80", "lighttpd", "lighttpd", allow_unverified=False
        )
        self.assertEqual(len(kept), 1)
        classified = classify_finding(kept[0], "1.4.80", "lighttpd", "lighttpd", cve_verified=False)
        self.assertEqual(classified["classification"], "likely")


class CaseDDuplicateAndObservationTests(unittest.TestCase):
    def test_same_cve_on_80_and_443_is_one_finding(self):
        finding = annotated(
            "CVE-2025-12642", "lighttpd", "1.4.35",
            severity="HIGH", classification="possible", confidence=0.45,
        )
        observation = {
            "cve": "", "description": "Missing HSTS header", "severity": "LOW",
            "finding_kind": "configuration", "is_vulnerability": False,
            "classification": "possible", "confidence": 0.5, "evidence": ["probe"],
        }
        vulnerabilities = {
            "tcp/80 http lighttpd 1.4.35": [dict(finding), dict(observation)],
            "tcp/443 https lighttpd 1.4.35": [dict(finding), dict(observation)],
        }
        unique = index_unique_findings(vulnerabilities)
        cve_items = [f for f in unique if f.get("cve") == "CVE-2025-12642"]
        self.assertEqual(len(cve_items), 1)
        self.assertEqual(set(cve_items[0]["ports"]), {"tcp/80", "tcp/443"})
        self.assertEqual(len(cve_items[0]["services"]), 2)
        observations = [f for f in unique if not f.get("cve")]
        self.assertEqual(len(observations), 1)
        self.assertEqual(set(observations[0]["ports"]), {"tcp/80", "tcp/443"})

    def test_report_separates_vulnerabilities_from_observations(self):
        data = {
            "target": "192.168.178.1",
            "services": [],
            "modules": {},
            "vulnerabilities": {
                "tcp/80 http lighttpd 1.4.35": [
                    annotated("CVE-2025-12642", "lighttpd", "1.4.35", severity="HIGH"),
                    {"cve": "", "description": "Missing HSTS", "severity": "LOW",
                     "finding_kind": "configuration", "is_vulnerability": False},
                ],
                "tcp/443 https lighttpd 1.4.35": [
                    annotated("CVE-2025-12642", "lighttpd", "1.4.35", severity="HIGH"),
                    {"cve": "", "description": "Missing HSTS", "severity": "LOW",
                     "finding_kind": "configuration", "is_vulnerability": False},
                ],
            },
        }
        vulnerabilities, observations = _split_findings(_unique_findings(data))
        self.assertEqual(len(vulnerabilities), 1)
        self.assertEqual(len(observations), 1)


class CaseEKEVAndEvidenceTests(unittest.TestCase):
    def test_kev_attaches_to_cve_not_target_and_failed_lookup_is_unavailable(self):
        findings = [
            {"cve": "CVE-2020-1350", "description": "SigRed", "severity": "CRITICAL"},
            {"cve": "CVE-2021-44228", "description": "Log4Shell", "severity": "CRITICAL"},
        ]
        with mock.patch.object(online, "fetch_epss_scores",
                               return_value={"CVE-2020-1350": 0.9, "CVE-2021-44228": 0.1}), \
             mock.patch.object(online, "fetch_kev_catalog",
                               return_value={"CVE-2020-1350"}), \
             mock.patch.object(online, "_kev_memory_cache",
                               {"_ok": True, "catalog": {"dateReleased": "2021-10-21"}}):
            enriched = online.enrich_with_epss_kev(findings)
        by_cve = {f["cve"]: f for f in enriched}
        self.assertTrue(by_cve["CVE-2020-1350"]["kev"])
        self.assertEqual(by_cve["CVE-2020-1350"]["kev_source"], "cisa_kev")
        self.assertNotIn("kev", by_cve["CVE-2021-44228"])
        self.assertEqual(by_cve["CVE-2021-44228"]["epss_score"], 0.1)
        self.assertTrue(all("kev_checked_at" in f for f in enriched))

        # A failed lookup must not be reported as "not known exploited".
        with mock.patch.object(online, "fetch_epss_scores", return_value={}), \
             mock.patch.object(online, "fetch_kev_catalog", return_value={"CVE-2020-1350"}), \
             mock.patch.object(online, "_kev_memory_cache", {"_ok": False}):
            failed = online.enrich_with_epss_kev([{"cve": "CVE-2020-1350"}])
        self.assertNotIn("kev", failed[0])
        self.assertEqual(failed[0]["kev_lookup"], "unavailable")

    def test_kev_does_not_change_classification(self):
        finding = nvd_finding(
            "CVE-2020-1350",
            [ref(build_cpe_23("microsoft", "dns_server", "*"))],
        )
        classified = classify_finding(finding, "2.71", "thekelleys", "dnsmasq",
                                     cve_verified=True)
        classified["kev"] = True
        self.assertEqual(classified["classification"], "not_affected")
        self.assertFalse(classified["kev"] and classified["classification"] == "confirmed")

    def test_risk_score_is_explainable_and_bounded(self):
        finding = {
            "cve": "CVE-2021-44228", "severity": "CRITICAL", "kev": True,
            "epss_score": 0.9, "classification": "confirmed", "confidence": 0.95,
        }
        scored = prioritize_finding(finding, exposure="internet")
        self.assertGreaterEqual(scored["risk_score"], 0)
        self.assertLessEqual(scored["risk_score"], 100)
        self.assertTrue(scored["risk_factors"])
        self.assertIn("EPSS", scored["risk_factors"][1])


class CaseFCountsAndReportingTests(unittest.TestCase):
    def test_report_counts_unique_cves_not_port_repetitions(self):
        data = {
            "target": "192.168.178.1",
            "services": [],
            "modules": {},
            "vulnerabilities": {
                "tcp/80 http lighttpd 1.4.35": [
                    annotated("CVE-2025-12642", "lighttpd", "1.4.35", severity="HIGH"),
                    {"cve": "", "description": "Missing HSTS", "severity": "LOW",
                     "finding_kind": "configuration", "is_vulnerability": False},
                ],
                "tcp/443 https lighttpd 1.4.35": [
                    annotated("CVE-2025-12642", "lighttpd", "1.4.35", severity="HIGH"),
                    {"cve": "", "description": "Missing HSTS", "severity": "LOW",
                     "finding_kind": "configuration", "is_vulnerability": False},
                ],
            },
            "summary": {
                "total_findings": 4,
                "vulnerability_count": 2,
                "configuration_observation_count": 2,
                "unique_cve_count": 1,
                "by_classification": {"confirmed": 0, "likely": 0, "possible": 2},
                "by_severity": {"HIGH": 2},
                "kev_count": 0,
                "exploit_reference_count": 0,
            },
        }
        vulnerabilities, observations = _split_findings(_unique_findings(data))
        self.assertEqual(len(vulnerabilities), 1)
        self.assertEqual(len(observations), 1)
        self.assertEqual(data["summary"]["unique_cve_count"], 1)
        # The report must not advertise 4 findings as vulnerabilities.
        self.assertLessEqual(len(vulnerabilities), data["summary"]["vulnerability_count"])


class AccuracyMetricsTests(unittest.TestCase):
    """Compute TP/TN/FP/FN from a small labeled dataset at runtime."""

    def setUp(self):
        # (finding, expected_reported_as_vulnerability, note)
        self.dataset = [
            (annotated("CVE-2021-45951", "dnsmasq", "2.71", "thekelleys",
                       classification="possible", _cpe_references=[
                           ref(build_cpe_23("thekelleys", "dnsmasq", "2.80"),
                               versionStartIncluding="2.80", versionEndExcluding="2.87")],
                       _version_ranges=[]), False, "dnsmasq 2.71 outside 2.80-2.86"),
            (annotated("CVE-2021-45951", "dnsmasq", "2.85", "thekelleys",
                       classification="possible", _cpe_references=[
                           ref(build_cpe_23("thekelleys", "dnsmasq", "2.80"),
                               versionStartIncluding="2.80", versionEndExcluding="2.87")],
                       _version_ranges=[]), True, "dnsmasq 2.85 inside range"),
            (annotated("CVE-2025-12642", "lighttpd", "1.4.35", "lighttpd",
                       classification="possible", _cpe_references=[
                           ref(build_cpe_23("lighttpd", "lighttpd", "1.4.80"),
                               versionStartIncluding="1.4.80")],
                       _version_ranges=[]), False, "lighttpd 1.4.35 before 1.4.80"),
            (annotated("CVE-2025-12642", "lighttpd", "1.4.80", "lighttpd",
                       classification="possible", _cpe_references=[
                           ref(build_cpe_23("lighttpd", "lighttpd", "1.4.80"),
                               versionStartIncluding="1.4.80")],
                       _version_ranges=[]), True, "lighttpd 1.4.80 in range"),
            (annotated("CVE-2020-1350", "dnsmasq", "2.71", "thekelleys",
                       classification="possible", _cpe_references=[
                           ref(build_cpe_23("microsoft", "dns_server", "*"))],
                       _version_ranges=[]), False, "SigRed product mismatch"),
            (annotated("CVE-2020-1350", "dns_server", "2.71", "microsoft",
                       classification="possible", _cpe_references=[
                           ref(build_cpe_23("microsoft", "dns_server", "*"))],
                       _version_ranges=[]), True, "SigRed on Microsoft DNS"),
            ({"cve": "CVE-2099-00001", "description": "unverifiable keyword hit",
              "severity": "HIGH", "product": "unknownsvc", "version": "1.0",
              "vendor": "", "_cpe_references": [], "_version_ranges": []}, False, "no CPE/range evidence"),
            (annotated("CVE-2024-00001", "openssh", "9.6", "openbsd",
                       classification="possible", _cpe_references=[
                           ref(build_cpe_23("openbsd", "openssh", "9.0"),
                               versionStartIncluding="9.0")],
                       _version_ranges=[]), True, "OpenSSH 9.6 in range"),
        ]

    def _expected_reported(self, finding) -> bool:
        """Replicate the pipeline decision, then compare with the label."""
        version = finding.get("version")
        if not version:
            return False
        vendor = finding.get("vendor") or ""
        product = finding.get("product") or ""
        affected, _ = version_affected(finding, version, vendor, product)
        return affected is True

    def test_metrics_are_computed_not_fabricated(self):
        tp = fp = tn = fn = 0
        for finding, expected, _note in self.dataset:
            actual = self._expected_reported(finding)
            if expected and actual:
                tp += 1
            elif not expected and actual:
                fp += 1
            elif not expected and not actual:
                tn += 1
            else:
                fn += 1
        total = len(self.dataset)
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        fnr = fn / (fn + tp) if (fn + tp) else 0.0
        self.assertEqual((tp, fp, tn, fn), (4, 0, 4, 0))
        self.assertAlmostEqual(precision, 1.0)
        self.assertAlmostEqual(recall, 1.0)
        self.assertAlmostEqual(f1, 1.0)
        self.assertAlmostEqual(fpr, 0.0)
        self.assertAlmostEqual(fnr, 0.0)
        self.assertEqual(total, 8)

    def test_classification_labels_are_used(self):
        finding = nvd_finding(
            "CVE-2021-45951",
            [ref(build_cpe_23("thekelleys", "dnsmasq", "2.80"),
                 versionStartIncluding="2.80", versionEndExcluding="2.87")],
        )
        confirmed = classify_finding(finding, "2.85", "thekelleys", "dnsmasq", True)
        not_affected = classify_finding(finding, "2.71", "thekelleys", "dnsmasq", True)
        self.assertEqual(confirmed["classification"], "confirmed")
        self.assertEqual(not_affected["classification"], "not_affected")
        self.assertEqual(CLASSIFICATION_LABELS["confirmed"], "Confirmed Vulnerable")


class ScriptAndNmapParsingTests(unittest.TestCase):
    def test_script_errors_are_not_reported_as_cves(self):
        from core.core import NemesisScanner
        scanner = NemesisScanner("127.0.0.1", vuln_check=False)
        findings = scanner._script_findings({
            "script": {"vuln": "Nmap script failed: error: connection refused"}
        })
        self.assertEqual(findings, [])

    def test_script_cves_are_possible_not_confirmed(self):
        from core.core import NemesisScanner
        scanner = NemesisScanner("127.0.0.1", vuln_check=False)
        findings = scanner._script_findings({
            "script": {"vuln": "PORT STATE SERVICE REASON RESULT\n80/tcp open http http|CVE-2021-44228"}
        })
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["cve"], "CVE-2021-44228")
        self.assertEqual(findings[0]["classification"], "possible")
        self.assertTrue(findings[0]["is_vulnerability"])

    def test_nmap_command_includes_target_once(self):
        import shutil
        import subprocess
        import sys

        from core.core import NemesisScanner

        if shutil.which("nmap") is None:
            self.skipTest("nmap not installed")
        scanner = NemesisScanner("127.0.0.1", scan_mode="quick", skip_ping=True)
        command = scanner._nmap_command("-p 8000")
        self.assertIn("127.0.0.1", command)
        self.assertEqual(command.count("127.0.0.1"), 1)
        self.assertIn("-oX", command)
        # Argument strings that already include the target must not duplicate it.
        full = scanner._nmap_command("-p 8000 127.0.0.1")
        self.assertEqual(full.count("127.0.0.1"), 1)
        # The generated command must actually parse as XML, not a mixed stream.
        process = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertIsNotNone(scanner._parse_nmap_xml(process.stdout))

    def test_async_nmap_handles_host_with_no_open_ports(self):
        import asyncio
        import shutil

        from core.core import NemesisScanner

        if shutil.which("nmap") is None:
            self.skipTest("nmap not installed")
        scanner = NemesisScanner("127.0.0.1", scan_mode="quick", skip_ping=True, vuln_check=False)
        ok = asyncio.run(scanner._run_nmap_async("-p 1"))
        self.assertTrue(ok, scanner._scan_notes)
        self.assertEqual(scanner.scan_data["status"]["state"], "up")
        self.assertEqual(scanner.scan_data["tcp"]["1"]["state"], "closed")
        self.assertEqual(scanner.extract_services(), [])

    def test_nmap_xml_parsing_and_dedup(self):
        from core.core import NemesisScanner
        xml = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun><host><status state="up"/>
<address addr="192.168.178.1" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="80"><state state="open"/>
<service name="http" product="lighttpd" version="1.4.35"/></port>
<port protocol="tcp" portid="443"><state state="open"/>
<service name="https" product="lighttpd" version="1.4.35"/></port></ports>
</host></nmaprun>"""
        parsed = NemesisScanner._parse_nmap_xml(xml)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["addresses"]["ipv4"], "192.168.178.1")
        self.assertEqual(parsed["tcp"]["80"]["version"], "1.4.35")
        self.assertEqual(parsed["tcp"]["443"]["name"], "https")
        services = [
            {"proto": "tcp", "port": 80, "name": "http", "product": "lighttpd", "version": "1.4.35"},
            {"proto": "tcp", "port": 443, "name": "https", "product": "lighttpd", "version": "1.4.35"},
        ]
        findings = {f"tcp/{s['port']} {s['name']} lighttpd 1.4.35": [
            annotated("CVE-2025-12642", "lighttpd", "1.4.35", severity="HIGH")
        ] for s in services}
        unique = index_unique_findings(findings)
        self.assertEqual(len([f for f in unique if f.get("cve")]), 1)


class ParserAndPlumbingRegressionTests(unittest.TestCase):
    def test_dns_parser_never_raises_on_malformed_packets(self):
        import random
        from core.webintel import parse_dns_response
        random.seed(1234)
        for _ in range(500):
            blob = bytes(random.getrandbits(8) for _ in range(random.randint(0, 160)))
            parse_dns_response(blob)  # must not raise

    def test_cpe_2_2_uri_is_parsed(self):
        parsed = parse_cpe_23("cpe:/a:apache:http_server:2.4.49")
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["vendor"], "apache")
        self.assertEqual(parsed["product"], "http_server")
        self.assertEqual(parsed["version"], "2.4.49")

    def test_ipv6_target_gets_bracketed_url(self):
        domain, base_url, host, is_ip = _normalize_target("::1")
        self.assertTrue(is_ip)
        self.assertEqual(base_url, "https://[::1]")
        self.assertEqual(host, "::1")

    def test_axfr_error_response_is_not_a_zone_transfer(self):
        import struct
        from unittest import mock
        from core.webintel import check_zone_transfer
        qid = 0x1234
        query = struct.pack(">HHHHHH", qid, 0, 1, 0, 0, 0) + b"\x00" * 20
        short_error = struct.pack(">HHHHHH", qid, 0x8005, 1, 0, 0, 0) + b"\x00" * 10
        with mock.patch("core.webintel._build_axfr_query", return_value=query), \
             mock.patch("core.webintel.socket.gethostbyname", return_value="127.0.0.1"), \
             mock.patch("core.webintel.socket.create_connection") as connection:
            sock = mock.Mock()
            sock.recv.side_effect = [struct.pack(">H", len(short_error)), short_error, b""]
            connection.return_value.__enter__.return_value = sock
            result = check_zone_transfer("example.com", ["ns1.example.com"])
        self.assertEqual(result["vulnerable"], [])

    def test_axfr_answer_records_are_reported(self):
        import struct
        from unittest import mock
        from core.webintel import check_zone_transfer
        qid = 0x1234
        query = struct.pack(">HHHHHH", qid, 0, 1, 0, 0, 0) + b"\x00" * 20
        payload = struct.pack(">HHHHHH", qid, 0x8000, 1, 3, 0, 0) + b"\x00" * 100
        with mock.patch("core.webintel._build_axfr_query", return_value=query), \
             mock.patch("core.webintel.socket.gethostbyname", return_value="127.0.0.1"), \
             mock.patch("core.webintel.socket.create_connection") as connection:
            sock = mock.Mock()
            sock.recv.side_effect = [struct.pack(">H", len(payload)), payload, b""]
            connection.return_value.__enter__.return_value = sock
            result = check_zone_transfer("example.com", ["ns1.example.com"])
        self.assertEqual(result["vulnerable"], ["ns1.example.com"])

    def test_module_classification_accepts_string_ports(self):
        from core.core import NemesisScanner
        scanner = NemesisScanner("127.0.0.1")
        modules = scanner.module_classification([
            {"port": "80", "proto": "tcp", "name": "http", "product": "", "version": ""}
        ])
        self.assertIn("HTTP(S) Exploitation", dict(modules))

    def test_history_and_schedules_are_private_and_atomic(self):
        import os
        import tempfile
        from pathlib import Path
        from core.history import RecentTargetStore
        from core import schedules as schedules_module
        with tempfile.TemporaryDirectory() as tmp:
            history_path = Path(tmp) / "recent.json"
            RecentTargetStore(history_path).add_target("10.0.0.1")
            self.assertEqual(os.stat(history_path).st_mode & 0o777, 0o600)
            original = schedules_module.SCHEDULES_PATH
            schedules_module.SCHEDULES_PATH = Path(tmp) / "schedules.json"
            try:
                schedules_module.add_schedule("example.com")
                self.assertEqual(os.stat(schedules_module.SCHEDULES_PATH).st_mode & 0o777, 0o600)
                with self.assertRaises(ValueError):
                    schedules_module.add_schedule("   ")
            finally:
                schedules_module.SCHEDULES_PATH = original

    def test_legacy_report_review_handles_missing_severity(self):
        from core.vulnerability.report_review import review_report
        legacy = {
            "target": "192.168.178.1",
            "services": ["tcp/53 domain dnsmasq 2.71"],
            "vulnerabilities": {
                "tcp/53 domain dnsmasq 2.71": [
                    {"cve": "CVE-2020-1350", "description": "legacy entry"}
                ]
            },
            "raw_services": [{"port": 53, "proto": "tcp", "name": "domain", "product": "dnsmasq", "version": "2.71"}],
        }
        findings, counts = review_report(legacy, include_local=False, online=False)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "UNKNOWN")
        self.assertEqual(findings[0]["classification"], "possible")
        self.assertEqual(counts["UNKNOWN"], 1)

    def test_console_report_handles_missing_services_and_notes(self):
        import io
        from contextlib import redirect_stdout
        from core.reporting import Reporter
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            Reporter.console_report({
                "target": "t", "os": "o", "timestamp": "x",
                "scan_status": {"complete": False, "notes": ["partial result"]},
            })
        output = buffer.getvalue()
        self.assertIn("No open services found", output)
        self.assertIn("partial result", output)
        self.assertIn("did not complete", output)


class WebIntelValidationTests(unittest.TestCase):
    def test_normalize_target_rejects_non_http_schemes_and_credentials(self):
        for bad in (
            "file:///etc/passwd",
            "gopher://example.com/",
            "ftp://example.com/x",
            "http://user:pass@example.com/",
            "not a host",
        ):
            with self.subTest(target=bad):
                with self.assertRaises(ValueError):
                    _normalize_target(bad)

    def test_http_get_refuses_non_http_schemes(self):
        self.assertIsNone(http_get("file:///etc/passwd")[0])

    def test_profile_website_rejects_non_http_targets(self):
        with self.assertRaises(ValueError):
            profile_website("file:///etc/passwd")

    def test_ip_geolocation_rejects_non_ip_values(self):
        self.assertEqual(ip_geolocation("not-an-ip"), {})


if __name__ == "__main__":
    unittest.main()