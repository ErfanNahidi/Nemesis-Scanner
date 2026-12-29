# =============================================================================
#  Nemesis Scanner 4.2.1 - Copyright (c) 2026 Erfan Nahidi
#  Author: Erfan Nahidi | https://github.com/ErfanNahidi/Nemesis-Scanner
#  Personal project of Erfan Nahidi. All rights reserved.
#  Do not remove this notice. Redistribution without written permission
#  from the author is prohibited. See LICENSE for terms.
# =============================================================================
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core.core import (
    NemesisScanner,
    QUICK_TCP,
    QUICK_UDP,
    _cert_expired,
    _describe_cert,
    configure_logging,
)
from core.reporting import Reporter, _csv_safe
from core.vulnerability.report_review import find_latest_report, review_report, _normalize_severity


class ScanModeTests(unittest.TestCase):
    def test_quick_mode_uses_fast_common_ports(self):
        scanner = NemesisScanner("127.0.0.1", scan_mode="quick", vuln_check=True)
        port_spec = scanner._build_port_spec()

        self.assertIn(f"T:{','.join(map(str, QUICK_TCP))}", port_spec)
        self.assertIn(f"U:{','.join(map(str, QUICK_UDP))}", port_spec)
        self.assertNotIn("T:1-1000", port_spec)

    def test_quick_mode_keeps_fast_scan_profile(self):
        scanner = NemesisScanner("127.0.0.1", scan_mode="quick", vuln_check=True)
        args = scanner._nmap_arguments()

        self.assertIn("-sV", args)
        self.assertIn("--script vuln", args)
        self.assertIn("-T5", args)
        self.assertNotIn("-p T:1-1000", args)


class PrivilegeAwareArgumentsTests(unittest.TestCase):
    def test_unprivileged_scans_do_not_request_os_detection_or_syn(self):
        scanner = NemesisScanner("127.0.0.1", scan_mode="common", vuln_check=True)
        with mock.patch("core.core._is_root", return_value=False):
            args = scanner._nmap_arguments()
        self.assertNotIn("-O", args)
        self.assertNotIn("--osscan-guess", args)

    def test_privileged_scans_keep_os_detection(self):
        scanner = NemesisScanner("127.0.0.1", scan_mode="common", vuln_check=True)
        with mock.patch("core.core._is_root", return_value=True):
            args = scanner._nmap_arguments()
        self.assertIn("-O", args)
        self.assertIn("--osscan-guess", args)

    def test_turbo_uses_connect_scan_without_root(self):
        scanner = NemesisScanner("127.0.0.1", scan_mode="turbo", turbo=True)
        with mock.patch("core.core._is_root", return_value=False):
            args = scanner._nmap_arguments()
        self.assertIn("-sT", args)
        self.assertNotIn("-sS", args)

    def test_turbo_uses_syn_scan_with_root(self):
        scanner = NemesisScanner("127.0.0.1", scan_mode="turbo", turbo=True)
        with mock.patch("core.core._is_root", return_value=True):
            args = scanner._nmap_arguments()
        self.assertIn("-sS", args)
        self.assertNotIn("-sT", args)

    def test_quick_vuln_scan_uses_lighter_version_intensity(self):
        scanner = NemesisScanner("127.0.0.1", scan_mode="quick", vuln_check=True)
        args = scanner._nmap_arguments()
        self.assertIn("--version-intensity 3", args)
        self.assertNotIn("--version-intensity 5", args)

    def test_common_mode_keeps_heavier_version_intensity(self):
        scanner = NemesisScanner("127.0.0.1", scan_mode="common", vuln_check=False)
        args = scanner._nmap_arguments()
        self.assertIn("--version-intensity 5", args)

    def test_fallback_arguments_include_ipv6_when_enabled(self):
        scanner = NemesisScanner("::1", scan_mode="quick", ipv6=True)
        self.assertIn("-6", scanner._fallback_arguments())
        scanner_v4 = NemesisScanner("127.0.0.1", scan_mode="quick")
        self.assertNotIn("-6", scanner_v4._fallback_arguments())


class TlsCertificateHelpersTests(unittest.TestCase):
    def test_expired_certificate_is_detected(self):
        self.assertTrue(_cert_expired("Jan  1 00:00:00 2000 GMT"))
        self.assertFalse(_cert_expired("Jan  1 00:00:00 2100 GMT"))
        self.assertFalse(_cert_expired("not a date"))

    def test_self_signed_certificate_is_reported(self):
        cert = {
            "issuer": ((("commonName", "host.local"),),),
            "subject": ((("commonName", "host.local"),),),
        }
        issues = _describe_cert(cert)
        self.assertIn("Self-signed certificate", issues)

    def test_expired_certificate_is_reported(self):
        cert = {
            "issuer": ((("commonName", "CA"),),),
            "subject": ((("commonName", "host.local"),),),
            "notAfter": "Jan  1 00:00:00 2000 GMT",
        }
        issues = _describe_cert(cert)
        self.assertIn("Certificate has expired", issues)


class ReportingTests(unittest.TestCase):
    def _sample_report(self):
        return {
            "target": "192.0.2.10",
            "os": "Linux",
            "timestamp": "2026-01-01T00:00:00",
            "services": ["tcp/80 http Apache 2.4.49"],
            "modules": {},
            "raw_services": [{
                "proto": "tcp", "port": 80, "name": "http",
                "product": "Apache", "version": "2.4.49",
            }],
            "vulnerabilities": {
                "tcp/80 http Apache 2.4.49": [{
                    "cve": "CVE-2021-41773",
                    "description": "=HYPERLINK(\"http://evil\")",
                    "severity": "HIGH",
                    "cvss_score": 9.8,
                    "exploits": [],
                }],
            },
        }

    def test_csv_report_neutralizes_formula_injection(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report.csv"
            Reporter.csv_report(self._sample_report(), str(output))
            content = output.read_text(encoding="utf-8")
        self.assertIn("'=HYPERLINK", content)
        self.assertNotIn(",=HYPERLINK", content)

    def test_html_report_escapes_markup(self):
        try:
            import jinja2  # noqa: F401
        except ImportError:
            self.skipTest("Jinja2 not installed")
        report = self._sample_report()
        report["raw_services"][0]["product"] = "<script>alert(1)</script>"
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report.html"
            Reporter.html_report(report, str(output))
            content = output.read_text(encoding="utf-8")
        self.assertNotIn("<script>alert(1)</script>", content)
        self.assertIn("&lt;script&gt;", content)

    def test_csv_safe_prefixes_dangerous_cells(self):
        self.assertEqual(_csv_safe("=1+1"), "'=1+1")
        self.assertEqual(_csv_safe("+cmd"), "'+cmd")
        self.assertEqual(_csv_safe("-2"), "'-2")
        self.assertEqual(_csv_safe("@x"), "'@x")
        self.assertEqual(_csv_safe("normal"), "normal")
        self.assertEqual(_csv_safe(None), "")


class ReportReviewTests(unittest.TestCase):
    def test_find_latest_report_skips_review_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp)
            scan_report = {"target": "192.0.2.10", "services": [], "vulnerabilities": {}}
            review_report = {"target": "192.0.2.10", "vulnerabilities": {"Reviewed findings": []}}
            (reports / "192.0.2.10_20260101_000000.json").write_text(json.dumps(scan_report))
            review_path = reports / "192.0.2.10_review.json"
            review_path.write_text(json.dumps(review_report))
            # Make the review file the newest so a naive latest-wins lookup would pick it.
            import os
            later = review_path.stat().st_mtime + 100
            os.utime(review_path, (later, later))

            found = find_latest_report("192.0.2.10", reports)
        self.assertIsNotNone(found)
        self.assertNotIn("Reviewed findings", found.get("vulnerabilities", {}))

    def test_normalize_severity_falls_back_to_cvss_score(self):
        normalized = _normalize_severity({"severity": "UNKNOWN", "cvss_score": 9.8})
        self.assertEqual(normalized["severity"], "CRITICAL")

    def test_review_report_enriches_context_and_dedupes(self):
        key = "tcp/80 http Apache httpd 2.4.49"
        report = {
            "target": "192.0.2.10",
            "raw_services": [{
                "proto": "tcp",
                "port": "80",
                "name": "http",
                "product": "Apache httpd",
                "version": "2.4.49",
            }],
            "vulnerabilities": {
                key: [
                    {
                        "cve": "CVE-2021-41773",
                        "severity": "CRITICAL",
                        "data_source": "nse_script",
                        "description": "old",
                        "evidence": [],
                    },
                    {
                        "cve": "CVE-2021-41773",
                        "severity": "CRITICAL",
                        "data_source": "local_database",
                        "description": "new",
                        "evidence": ["advisory"],
                    },
                ]
            },
        }
        findings, counts = review_report(report, include_local=False, online=False)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["data_source"], "local_database")
        self.assertEqual(finding["description"], "new")
        self.assertEqual(finding["detected_product"], "Apache httpd")
        self.assertEqual(finding["detected_version"], "2.4.49")
        self.assertIn("advisory", finding["evidence"])
        self.assertEqual(counts["CRITICAL"], 1)
        self.assertEqual(counts["_configuration_observations"], 0)


class ConfigAndLoggingTests(unittest.TestCase):
    def test_configure_logging_is_idempotent(self):
        import logging
        nemesis_logger = logging.getLogger("NemesisScanner")
        nemesis_logger.handlers.clear()
        configure_logging(verbose=False)
        first = len(nemesis_logger.handlers)
        configure_logging(verbose=False)
        second = len(nemesis_logger.handlers)
        self.assertEqual(first, 1)
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()

class CpeMappingTests(unittest.TestCase):
    def test_common_products_map_to_cpe(self):
        from core.vulnerability.cpe import cpe_match_from_service, normalize_product
        self.assertEqual(
            cpe_match_from_service("http", "Apache httpd", "2.4.49"),
            "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
        )
        # CPE 2.3 formatted strings must contain all 13 components.
        self.assertEqual(
            cpe_match_from_service("http", "Apache httpd", "2.4.49").count(":"), 12
        )
        self.assertEqual(
            cpe_match_from_service("ssh", "OpenSSH", "8.9p1"),
            "cpe:2.3:a:openbsd:openssh:8.9:*:*:*:*:*:*:*",
        )
        self.assertEqual(normalize_product("ms-sql-s", "Microsoft SQL Server"), ("microsoft", "sql_server"))

    def test_unmappable_product_returns_none(self):
        from core.vulnerability.cpe import cpe_match_from_service
        self.assertIsNone(cpe_match_from_service("unknown-svc", " WeirdProduct 1.2 ", "1.2"))

    def test_version_filtering_removes_out_of_range_cves(self):
        from core.vulnerability.cpe import findings_for_version
        ranges = [{"versionStartIncluding": "2.4.49", "versionEndExcluding": "2.4.50"}]
        findings = [{"cve": "CVE-X", "_version_ranges": ranges}]
        self.assertEqual(findings_for_version(findings, "2.4.49"), findings)
        self.assertEqual(findings_for_version(findings, "2.4.48"), [])
        self.assertEqual(findings_for_version(findings, "2.4.50"), [])

    def test_version_compare(self):
        from core.vulnerability.cpe import _version_compare
        self.assertLess(_version_compare("2.4.49", "2.4.50"), 0)
        self.assertGreater(_version_compare("10.0", "9.9"), 0)
        self.assertEqual(_version_compare("1.0", "1.0.0"), 0)


class SnmpProbeTests(unittest.TestCase):
    def test_snmp_getrequest_builds_valid_ber(self):
        from core.core import build_snmp_getrequest, _parse_snmp_response
        packet = build_snmp_getrequest("public")
        self.assertGreater(len(packet), 20)
        self.assertEqual(packet[0], 0x30)  # SEQUENCE
        self.assertIn(b"public", packet)

    def test_parse_snmp_response_extracts_octet_string(self):
        from core.core import _parse_snmp_response, _ber_encode, _ber_encode_octet_string, _ber_encode_oid
        # Realistic GetResponse PDU: OID varbind followed by an OCTET STRING value
        value = b"Linux device 5.15.0"
        varbind = _ber_encode_oid("1.3.6.1.2.1.1.1.0") + _ber_encode_octet_string("Linux device 5.15.0")
        pdu = _ber_encode(0xA0, varbind)
        self.assertEqual(_parse_snmp_response(pdu), "Linux device 5.15.0")


class WebHardeningCheckTests(unittest.TestCase):
    def test_sensitive_path_detection_requires_content_match(self):
        from core import core
        from unittest import mock

        git_config_body = b"[core]\n\trepositoryformatversion = 0\n"
        with mock.patch.object(core, "_http_request") as fake_request:
            fake_request.return_value = ({}, "HTTP/1.1 200 OK", git_config_body)
            issues = core.check_sensitive_paths("127.0.0.1", 80, paths=[("/.git/config", "Exposed Git repository metadata")])
        self.assertEqual(len(issues), 1)
        self.assertIn("Exposed Git repository", issues[0])

    def test_sensitive_path_spa_catchall_not_flagged(self):
        from core import core
        from unittest import mock

        spa_body = b"<!DOCTYPE html><html><div id=root></div></html>"
        with mock.patch.object(core, "_http_request") as fake_request:
            fake_request.return_value = ({}, "HTTP/1.1 200 OK", spa_body)
            issues = core.check_sensitive_paths("127.0.0.1", 80, paths=[("/.git/config", "Exposed Git repository metadata")])
        self.assertEqual(issues, [])

    def test_cookie_flags_missing_httponly(self):
        from core import core
        from unittest import mock

        with mock.patch.object(core, "_http_request") as fake_request:
            fake_request.return_value = ({"set-cookie": "sessionid=abc123; Path=/"}, "HTTP/1.1 200 OK", b"")
            issues = core.check_http_cookie_flags("127.0.0.1", 80)
        self.assertTrue(any("HttpOnly" in issue for issue in issues))

    def test_dangerous_methods_from_allow_header(self):
        from core import core
        from unittest import mock

        with mock.patch.object(core, "_http_request") as fake_request:
            fake_request.return_value = ({"allow": "GET, HEAD, PUT, DELETE"}, "HTTP/1.1 200 OK", b"")
            issues = core.check_http_dangerous_methods("127.0.0.1", 80)
        self.assertTrue(any("PUT" in issue for issue in issues))
        self.assertTrue(any("DELETE" in issue for issue in issues))


class EpssKevEnrichmentTests(unittest.TestCase):
    def test_enrich_adds_epss_and_kev(self):
        from core.vulnerability import online
        from unittest import mock

        findings = [{"cve": "CVE-2021-44228"}, {"cve": "CVE-2023-1234"}]
        with mock.patch.object(online.requests, "get") as fake_get:
            epss_response = mock.Mock()
            epss_response.json.return_value = {"data": [{"cve": "CVE-2021-44228", "epss": 0.955}]}
            epss_response.raise_for_status = mock.Mock()
            kev_response = mock.Mock()
            kev_response.json.return_value = {"vulnerabilities": [{"cveID": "CVE-2021-44228"}]}
            kev_response.raise_for_status = mock.Mock()
            fake_get.side_effect = [epss_response, kev_response]
            online._epss_memory_cache.clear()
            online._kev_memory_cache.clear()
            enriched = online.enrich_with_epss_kev(findings)
        self.assertAlmostEqual(enriched[0]["epss_score"], 0.955)
        self.assertTrue(enriched[0]["kev"])
        self.assertNotIn("kev", enriched[1])

    def test_epss_batch_deduplicates(self):
        from core.vulnerability import online
        from unittest import mock

        findings = [{"cve": "CVE-2021-44228"}, {"cve": "CVE-2021-44228"}]
        with mock.patch.object(online.requests, "get") as fake_get:
            response = mock.Mock()
            response.json.return_value = {"data": [{"cve": "CVE-2021-44228", "epss": 0.5}]}
            response.raise_for_status = mock.Mock()
            fake_get.return_value = response
            online._epss_memory_cache.clear()
            online._kev_memory_cache.clear()
            with mock.patch.object(online, "fetch_kev_catalog", return_value=set()):
                enriched = online.enrich_with_epss_kev(findings)
        self.assertTrue(all(f.get("epss_score") == 0.5 for f in enriched))


class WebIntelTests(unittest.TestCase):
    def test_dns_query_packet_building(self):
        from core.webintel import _build_dns_query
        packet = _build_dns_query("example.com", "A", 0x1234)
        self.assertEqual(len(packet) > 12, True)
        self.assertIn(b"example", packet)
        # Header: ID, flags=0x0100 (recursion desired), 1 question
        self.assertEqual(packet[:2], b"\x12\x34")
        self.assertEqual(packet[2:4], b"\x01\x00")

    def test_dns_response_parsing(self):
        from core.webintel import parse_dns_response, _build_dns_query
        # Build a fake response: header + question + one A record
        query = _build_dns_query("example.com", "A", 0x1234)
        question = query[12:]
        header = b"\x12\x34" + b"\x81\x80" + b"\x00\x01" + b"\x00\x01" + b"\x00\x00" + b"\x00\x00"
        name = b"\x07example\x03com\x00"
        record = name + b"\x00\x01" + b"\x00\x01" + b"\x00\x00\x00\x3c" + b"\x00\x04" + bytes([93,184,216,34])
        packet = header + question + record
        records = parse_dns_response(packet)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["type"], "A")
        self.assertEqual(records[0]["data"], "93.184.216.34")

    def test_whois_field_extraction(self):
        from core.webintel import parse_whois
        raw = """Domain Name: EXAMPLE.COM
Registry Domain ID: 2336799_DOMAIN_COM-VRSN
Registrar WHOIS Server: whois.iana.org
Registrar URL: http://res-dom.iana.org
Updated Date: 2025-08-14T07:01:34Z
Creation Date: 1995-08-14T04:00:00Z
Registry Expiry Date: 2026-08-13T04:00:00Z
Registrar: RESERVED-Internet Assigned Numbers Authority
Registrar IANA ID: 376
Registrant Organization: Internet Assigned Numbers Authority
Registrant Country: US
Name Server: A.IANA-SERVERS.NET
Name Server: B.IANA-SERVERS.NET
DNSSEC: signedDelegation
Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited
>>> Last update of whois database: 2026-12-28T00:00:00Z <<<"""
        parsed = parse_whois(raw)
        self.assertEqual(parsed["domain name"], "EXAMPLE.COM")
        self.assertEqual(parsed["registrar"], "RESERVED-Internet Assigned Numbers Authority")
        self.assertIn("A.IANA-SERVERS.NET", parsed["name_servers"])
        self.assertIn("B.IANA-SERVERS.NET", parsed["name_servers"])
        self.assertEqual(parsed["dnssec"], "signedDelegation")

    def test_spf_analysis(self):
        from core.webintel import analyze_spf
        strict = analyze_spf(["v=spf1 include:_spf.google.com -all"])
        self.assertEqual(strict["policy"], "strict (-all)")
        self.assertEqual(strict["issues"], [])
        permissive = analyze_spf(["v=spf1 +all"])
        self.assertTrue(any("permissive" in i for i in permissive["issues"]))
        missing = analyze_spf([])
        self.assertTrue(any("No SPF" in i for i in missing["issues"]))

    def test_tech_fingerprinting(self):
        from core.webintel import fingerprint_technologies
        headers = {"server": "cloudflare", "cf-ray": "abc", "x-powered-by": "PHP/8.1"}
        body = b'<html><a href="/wp-content/x.css">x</a></html>'
        techs = fingerprint_technologies(headers, body)
        names = {t["name"] for t in techs}
        self.assertIn("Cloudflare", names)
        self.assertIn("PHP", names)
        self.assertIn("WordPress", names)

    def test_security_header_audit(self):
        from core.webintel import audit_security_headers
        missing, disclosed = audit_security_headers({"server": "nginx/1.24"})
        missing_checks = [m["check"] for m in missing]
        self.assertTrue(any("HSTS" in c for c in missing_checks))
        self.assertTrue(any("Content-Security-Policy" in c for c in missing_checks))
        self.assertTrue(any("Server version" in d["check"] for d in disclosed))

    def test_target_normalization(self):
        from core.webintel import _normalize_target, _domain_of
        self.assertEqual(_normalize_target("example.com"), ("example.com", "https://example.com", "example.com", False))
        self.assertEqual(_normalize_target("https://sub.example.com/path"), ("sub.example.com", "https://sub.example.com", "sub.example.com", False))
        self.assertEqual(_normalize_target("1.2.3.4")[3], True)
        self.assertEqual(_domain_of("www.example.co.uk"), "example.co.uk")
        self.assertEqual(_domain_of("a.b.example.com"), "example.com")

    def test_cookie_audit(self):
        from core.webintel import audit_cookies_web
        findings = audit_cookies_web({"set-cookie": "sid=abc; Path=/"}, is_https=True)
        checks = [f["check"] for f in findings]
        self.assertTrue(any("HttpOnly" in c for c in checks))
        self.assertTrue(any("Secure" in c for c in checks))
        clean = audit_cookies_web({"set-cookie": "sid=abc; HttpOnly; Secure"}, is_https=True)
        self.assertEqual(clean, [])

    def test_dmarc_analysis(self):
        from core.webintel import analyze_dmarc
        from unittest import mock
        with mock.patch("core.webintel.query_dns", return_value=[
            {"name": "_dmarc.example.com", "type": "TXT", "ttl": "300", "data": "v=DMARC1; p=reject; rua=mailto:reports@example.com"}
        ]):
            result = analyze_dmarc("example.com")
        self.assertEqual(result["policy_strength"], "reject (strongest)")
        self.assertEqual(result["issues"], [])

    def test_dmarc_missing(self):
        from core.webintel import analyze_dmarc
        from unittest import mock
        with mock.patch("core.webintel.query_dns", return_value=[]):
            result = analyze_dmarc("example.com")
        self.assertTrue(any("No DMARC" in i for i in result["issues"]))


class DualModeMenuTests(unittest.TestCase):
    def test_parse_menu_input_handles_numbers_commands_and_help(self):
        from cli.ui import parse_menu_input
        self.assertEqual(parse_menu_input("1"), ("menu", "1"))
        self.assertEqual(parse_menu_input("0"), ("menu", "0"))
        self.assertEqual(parse_menu_input("4 example.com"), ("direct", "4", "example.com"))
        self.assertEqual(parse_menu_input("scan 192.168.1.10"), ("command", "scan", "192.168.1.10"))
        self.assertEqual(parse_menu_input("web example.com"), ("command", "web", "example.com"))
        self.assertEqual(parse_menu_input("?"), ("help",))
        self.assertEqual(parse_menu_input("help"), ("help",))
        self.assertEqual(parse_menu_input("gibberish"), ("invalid", "gibberish"))
        self.assertEqual(parse_menu_input(""), ("invalid", ""))


class ScanDiffTests(unittest.TestCase):
    def test_diff_detects_added_and_removed_services(self):
        from core.scan_diff import diff_reports
        old = {"target": "example.com", "timestamp": "t1",
               "services": ["tcp/80 http nginx 1.24"],
               "vulnerabilities": {}}
        new = {"target": "example.com", "timestamp": "t2",
               "services": ["tcp/80 http nginx 1.24", "tcp/22 ssh OpenSSH 8.9"],
               "vulnerabilities": {}}
        result = diff_reports(old, new)
        self.assertEqual(len(result["services_added"]), 1)
        self.assertIn("tcp/22", result["services_added"][0])
        self.assertEqual(result["services_removed"], [])

    def test_diff_detects_new_and_resolved_vulns(self):
        from core.scan_diff import diff_reports
        old = {"target": "x", "services": [],
               "vulnerabilities": {"svc": [{"cve": "CVE-OLD", "severity": "HIGH", "description": "old"}]}}
        new = {"target": "x", "services": [],
               "vulnerabilities": {"svc": [{"cve": "CVE-NEW", "severity": "CRITICAL", "description": "new"}]}}
        result = diff_reports(old, new)
        self.assertEqual([v["cve"] for v in result["vulnerabilities_new"]], ["CVE-NEW"])
        self.assertEqual([v["cve"] for v in result["vulnerabilities_resolved"]], ["CVE-OLD"])

    def test_diff_web_findings(self):
        from core.scan_diff import diff_reports
        old = {"target": "x", "findings": [{"check": "Missing HSTS header", "severity": "HIGH"}]}
        new = {"target": "x", "findings": [{"check": "Missing CSP header", "severity": "HIGH"}]}
        result = diff_reports(old, new)
        self.assertEqual(result["findings_new"][0]["check"], "Missing CSP header")
        self.assertEqual(result["findings_resolved"][0]["check"], "Missing HSTS header")

    def test_diff_no_changes(self):
        from core.scan_diff import diff_reports, render_diff
        report = {"target": "x", "timestamp": "t", "services": ["tcp/80 http"], "vulnerabilities": {}}
        result = diff_reports(report, dict(report))
        self.assertFalse(any(result["summary"].values()))
        self.assertIn("No changes", render_diff(result))


class AttackChainTests(unittest.TestCase):
    def test_exposed_admin_panel_chain(self):
        from core.attack_chain import correlate_attack_chains
        findings = [
            {"check": "Administration console exposed (/console)", "severity": "HIGH"},
            {"check": "Tomcat manager application exposed (/manager/html)", "severity": "HIGH"},
        ]
        chains = correlate_attack_chains(findings)
        self.assertTrue(any(c["id"] == "initial_access_web" for c in chains))

    def test_credential_exposure_chain_is_critical(self):
        from core.attack_chain import correlate_attack_chains
        findings = [{"check": "Exposed Git repository metadata (/.git/config)", "severity": "HIGH"}]
        chains = correlate_attack_chains(findings)
        self.assertEqual(chains[0]["severity"], "CRITICAL")

    def test_email_chain_groups_spf_and_dmarc(self):
        from core.attack_chain import correlate_attack_chains
        findings = [
            {"check": "SPF: No SPF record published", "severity": "MEDIUM"},
            {"check": "DMARC: No DMARC record published", "severity": "MEDIUM"},
        ]
        chains = correlate_attack_chains(findings)
        email = next(c for c in chains if c["id"] == "email_spoofing_chain")
        self.assertEqual(email["finding_count"], 2)

    def test_no_chains_for_unrelated_findings(self):
        from core.attack_chain import correlate_attack_chains, render_attack_chains
        findings = [{"check": "Missing Referrer-Policy header", "severity": "LOW"}]
        chains = correlate_attack_chains(findings)
        self.assertEqual(chains, [])
        self.assertIn("No multi-step", render_attack_chains(chains))


class ScheduleTests(unittest.TestCase):
    def setUp(self):
        from unittest import mock
        from core import schedules as schedules_module
        self.tmp_patcher = mock.patch.object(schedules_module, "SCHEDULES_PATH")
        self.mock_path = self.tmp_patcher.start()
        import tempfile
        self.tmpdir = tempfile.TemporaryDirectory()
        from pathlib import Path
        self.mock_path.return_value = Path(self.tmpdir.name) / "schedules.json"
        # SCHEDULES_PATH is read at call time via module attribute
        self.path_patch = mock.patch.object(schedules_module, "SCHEDULES_PATH", Path(self.tmpdir.name) / "schedules.json")
        self.path_patch.start()

    def tearDown(self):
        import tempfile
        self.path_patch.stop()
        self.tmp_patcher.stop()
        self.tmpdir.cleanup()

    def test_add_list_remove_schedule(self):
        from core.schedules import add_schedule, list_schedules, remove_schedule
        add_schedule("example.com", level="standard", cadence="daily")
        self.assertEqual(len(list_schedules()), 1)
        self.assertEqual(list_schedules()[0]["target"], "example.com")
        add_schedule("example.com", level="deep", cadence="weekly")
        self.assertEqual(len(list_schedules()), 1)
        self.assertEqual(list_schedules()[0]["level"], "deep")
        self.assertTrue(remove_schedule("example.com"))
        self.assertEqual(list_schedules(), [])

    def test_invalid_level_rejected(self):
        from core.schedules import add_schedule
        with self.assertRaises(ValueError):
            add_schedule("x", level="nonsense")

    def test_is_due(self):
        from core.schedules import is_due
        from datetime import datetime, timedelta
        self.assertTrue(is_due({"cadence": "daily", "last_run": None}))
        recent = (datetime.now() - timedelta(hours=1)).isoformat()
        self.assertFalse(is_due({"cadence": "daily", "last_run": recent}))
        old = (datetime.now() - timedelta(days=2)).isoformat()
        self.assertTrue(is_due({"cadence": "daily", "last_run": old}))


class WatermarkTests(unittest.TestCase):
    def test_json_report_carries_author_metadata(self):
        import tempfile
        from pathlib import Path
        from core.reporting import Reporter
        import json
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report.json"
            Reporter.json_report({"target": "x", "timestamp": "t"}, str(output))
            data = json.loads(output.read_text())
        self.assertEqual(data["_meta"]["author"], "Erfan Nahidi")
        self.assertEqual(data["_meta"]["generated_by"], "Nemesis Scanner")

    def test_version_bumped(self):
        from core.core import VERSION, AUTHOR
        self.assertEqual(VERSION, "4.2.1")
        self.assertEqual(AUTHOR, "Erfan Nahidi")
