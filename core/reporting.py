# =============================================================================
#  Nemesis Scanner 4.2.1 - Copyright (c) 2026 Erfan Nahidi
#  Author: Erfan Nahidi | https://github.com/ErfanNahidi/Nemesis-Scanner
#  Personal project of Erfan Nahidi. All rights reserved.
#  Do not remove this notice. Redistribution without written permission
#  from the author is prohibited. See LICENSE for terms.
# =============================================================================
import csv
import json
import logging
import os
import smtplib
import ssl
import tempfile
from email.message import EmailMessage
from typing import List

from .core import AUTHOR, VERSION
from .vulnerability.matching import (
    CLASSIFICATION_LABELS,
    CONFIRMED,
    LIKELY,
    POSSIBLE,
    index_unique_findings,
)

try:
    from colorama import Fore, Style
except ImportError:  # ANSI codes work natively on Linux/macOS terminals
    class _Fore:
        CYAN = "\033[1;36m"
        YELLOW = "\033[1;33m"
        GREEN = "\033[1;32m"
        RED = "\033[1;31m"
        WHITE = "\033[1;37m"
        MAGENTA = "\033[1;35m"
        LIGHTRED_EX = "\033[1;91m"
        BLUE = "\033[1;34m"

    class _Style:
        RESET_ALL = "\033[0m"

    Fore = _Fore()
    Style = _Style()

try:
    from jinja2 import Environment
    HAS_JINJA = True
except ImportError:
    HAS_JINJA = False

logger = logging.getLogger("NemesisScanner")

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
CLASSIFICATION_ORDER = {CONFIRMED: 0, LIKELY: 1, POSSIBLE: 2}


def _unique_findings(data: dict) -> List[dict]:
    """Return de-duplicated findings, deriving them when the payload is old."""
    unique = data.get("vulnerabilities_unique")
    if not isinstance(unique, list):
        unique = index_unique_findings(data.get("vulnerabilities", {}) or {})
    findings = []
    for raw in unique:
        finding = dict(raw)
        if not finding.get("finding_kind"):
            finding["finding_kind"] = "vulnerability" if finding.get("cve") else "configuration"
        if "is_vulnerability" not in finding:
            finding["is_vulnerability"] = (
                finding.get("finding_kind") == "vulnerability" and bool(finding.get("cve"))
            )
        findings.append(finding)
    return findings


def _split_findings(findings: List[dict]) -> tuple:
    vulnerabilities = [
        finding for finding in findings
        if finding.get("is_vulnerability") and finding.get("cve")
    ]
    vuln_ids = {id(finding) for finding in vulnerabilities}
    observations = [finding for finding in findings if id(finding) not in vuln_ids]
    return vulnerabilities, observations


def _classification_rank(finding: dict) -> int:
    return CLASSIFICATION_ORDER.get(finding.get("classification"), 3)


def _sort_key(vulnerability: dict) -> tuple:
    severity = str(vulnerability.get("severity", "UNKNOWN")).upper()
    score = vulnerability.get("cvss_score")
    risk = vulnerability.get("risk_score")
    return (
        _classification_rank(vulnerability),
        SEVERITY_ORDER.get(severity, 4),
        -(risk if isinstance(risk, (int, float)) else (score if isinstance(score, (int, float)) else 0)),
    )


def _atomic_write(output_path: str, content: str) -> None:
    """Write via a unique temp file in the same directory, owner-only.

    The temp file is created with ``mkstemp`` (0600) and atomically replaced,
    so concurrent writers cannot clobber each other's temporary path and a
    crash never leaves a half-written or world-readable report.
    """
    directory = os.path.dirname(os.path.abspath(output_path))
    os.makedirs(directory, exist_ok=True)
    descriptor, temporary_path = tempfile.mkstemp(
        prefix=".nemesis-report-", suffix=".tmp", dir=directory
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as output_file:
            output_file.write(content)
            output_file.flush()
            os.fsync(output_file.fileno())
        os.chmod(temporary_path, 0o600)
        os.replace(temporary_path, output_path)
        os.chmod(output_path, 0o600)
    finally:
        if os.path.exists(temporary_path):
            try:
                os.unlink(temporary_path)
            except OSError:
                pass


def _csv_safe(value) -> str:
    """Neutralize spreadsheet formula injection in CSV cells."""
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


def _sort_key(vulnerability: dict) -> tuple:
    severity = str(vulnerability.get("severity", "UNKNOWN")).upper()
    score = vulnerability.get("cvss_score")
    return (SEVERITY_ORDER.get(severity, 4), -(score if isinstance(score, (int, float)) else 0))


class Reporter:
    @staticmethod
    def console_report(data: dict, verbose: bool = False):
        if data.get("web_intel"):
            Reporter.console_web_intel_report(data, verbose=verbose)
            return
        print(Fore.CYAN + "=" * 70)
        print(Fore.YELLOW + f"  Scan Report for {data['target']}")
        print(Fore.YELLOW + f"  OS: {data.get('os', 'Unknown')} | Time: {data['timestamp']}")
        print(Fore.CYAN + "=" * 70 + Style.RESET_ALL)

        services_display = data.get("services") or []
        print(Fore.GREEN + "\n[Services]")
        for service in services_display:
            print(f"  {service}")
        if not services_display:
            print("  No open services found.")

        modules = data.get("modules") or {}
        print(Fore.GREEN + "\n[Module Classification]")
        if modules:
            for module, services in modules.items():
                if services:
                    print(Fore.MAGENTA + f"  {module}:")
                    for service in services:
                        print(f"    - {service}")
        else:
            print("  No modules matched.")

        scan_status = data.get("scan_status") or {}
        for note in scan_status.get("notes") or []:
            print(Fore.YELLOW + f"  Scan note: {note}" + Style.RESET_ALL)
        if not scan_status.get("complete", True):
            print(Fore.RED + "  Scan did not complete; results may be partial." + Style.RESET_ALL)

        vulnerabilities, observations = _split_findings(_unique_findings(data))
        summary = data.get("summary") or {}
        if vulnerabilities or observations:
            print(Fore.RED + "\n[Vulnerabilities]" + Style.RESET_ALL)
            if not vulnerabilities:
                print("  No defensible software vulnerabilities were identified.")
            else:
                counts = summary.get("by_classification") or {}
                classification_summary = ", ".join(
                    f"{CLASSIFICATION_LABELS.get(key, key)}: {counts.get(key, 0)}"
                    for key in (CONFIRMED, LIKELY, POSSIBLE)
                    if counts.get(key)
                )
                print(
                    Fore.YELLOW
                    + f"  {len(vulnerabilities)} unique vulnerability finding(s)"
                    + (f" ({classification_summary})" if classification_summary else "")
                    + Style.RESET_ALL
                )
                kev_count = sum(1 for item in vulnerabilities if item.get("kev"))
                if kev_count:
                    print(Fore.RED + f"  {kev_count} CVE(s) also listed in CISA KEV (exploitation status, not target confirmation)")
                for vulnerability in sorted(vulnerabilities, key=_sort_key):
                    severity = str(vulnerability.get("severity", "UNKNOWN")).upper()
                    color = (
                        Fore.RED if severity == "CRITICAL"
                        else Fore.LIGHTRED_EX if severity == "HIGH"
                        else Fore.YELLOW if severity == "MEDIUM"
                        else Fore.BLUE
                    )
                    classification = str(vulnerability.get("classification", "possible"))
                    badges = [f"{CLASSIFICATION_LABELS.get(classification, classification)}"]
                    if vulnerability.get("kev"):
                        badges.append("KEV")
                    if vulnerability.get("epss_percentile") is not None:
                        badges.append(f"EPSS {vulnerability['epss_percentile']}%")
                    if vulnerability.get("exploit_available"):
                        badges.append("EXPLOIT REF")
                    badge_text = f" [{'] ['.join(badges)}]" if badges else ""
                    ports = vulnerability.get("ports") or []
                    services = vulnerability.get("services") or []
                    evidence_scope = f"  ports={', '.join(ports)}" if ports else ""
                    if services and len(services) > 1:
                        evidence_scope += f"  ({len(services)} services)"
                    print(color + f"    [{severity}] {vulnerability.get('description', '')}{badge_text}{evidence_scope}")
                    if vulnerability.get("cve"):
                        cvss_vector = vulnerability.get("cvss_vector") or ""
                        print(
                            Fore.YELLOW
                            + f"        CVE: {vulnerability['cve']} "
                            + f"(CVSS: {vulnerability.get('cvss_score', 'N/A')})  | "
                            + f"Exploit-DB: {vulnerability.get('exploitdb_url', '')}"
                        )
                        print(
                            Fore.YELLOW
                            + f"        Classification: {CLASSIFICATION_LABELS.get(classification, classification)}"
                            + f" | confidence: {vulnerability.get('confidence', 'N/A')}"
                        )
                        if vulnerability.get("classification_reason"):
                            print(Fore.CYAN + f"        Reason: {vulnerability['classification_reason']}")
                        if cvss_vector:
                            print(Fore.YELLOW + f"        Vector: {cvss_vector}")
                        if vulnerability.get("cwe"):
                            print(Fore.YELLOW + f"        Weakness: {vulnerability['cwe']}")
                        if verbose and vulnerability.get("data_source"):
                            print(Fore.CYAN + f"        Source: {vulnerability['data_source']}")
                        if verbose and vulnerability.get("evidence"):
                            for item in vulnerability["evidence"][:4]:
                                print(Fore.CYAN + f"        Evidence: {item}")
                    for exploit in vulnerability.get("exploits", []):
                        print(Fore.MAGENTA + f"        Exploit reference: {exploit['title']} ({exploit['url']})")
            if observations:
                print(Fore.CYAN + "\n[Configuration observations]")
                print("  Probes/configuration issues, not CVE matches.")
                for observation in sorted(observations, key=_sort_key):
                    severity = str(observation.get("severity", "INFO")).upper()
                    ports = observation.get("ports") or []
                    scope = f"  ports={', '.join(ports)}" if ports else ""
                    print(Fore.BLUE + f"    [{severity}] {observation.get('description', '')}{scope}")

    @staticmethod
    def console_web_intel_report(data: dict, verbose: bool = False):
        """Render the website-intelligence profile produced by core.webintel."""
        profile = data.get("web_intel") or data
        print(Fore.CYAN + "=" * 70)
        print(Fore.YELLOW + f"  Website Intelligence: {profile.get('target', '')}")
        print(Fore.YELLOW + f"  Level: {profile.get('level', '')} | Time: {profile.get('timestamp', '')}"
              + (f" | Elapsed: {profile.get('elapsed_seconds')}s" if profile.get('elapsed_seconds') else ""))
        print(Fore.CYAN + "=" * 70 + Style.RESET_ALL)

        dns = profile.get("dns", {})
        ipv4s = dns.get("A", [])
        ipv6s = dns.get("AAAA", [])
        if ipv4s or ipv6s:
            print(Fore.GREEN + "\n[IP Addresses]")
            for ip_value in ipv4s:
                print(f"  {Fore.WHITE}{ip_value}{Style.RESET_ALL}  (IPv4)")
            for ip_value in ipv6s:
                print(f"  {ip_value}  (IPv6)")

        if dns:
            print(Fore.GREEN + "\n[DNS Records]")
            for record_type, values in dns.items():
                for value in values:
                    print(f"  {record_type:<6} {value}")

        whois_data = profile.get("whois", {})
        if whois_data and not whois_data.get("error"):
            print(Fore.GREEN + "\n[WHOIS]")
            for key in ("domain name", "registrar", "creation date", "registry expiry date",
                        "registrant organization", "registrant country", "dnssec", "name servers", "status"):
                if whois_data.get(key):
                    label = key.replace("registry ", "").title()
                    print(f"  {label:<20} {whois_data[key]}")

        geo = profile.get("geolocation", {})
        if geo:
            print(Fore.GREEN + "\n[IP Geolocation]")
            print(f"  {geo.get('country', '')} / {geo.get('city', '')} — {geo.get('isp', '')}")
            if geo.get("hosting") == "True":
                print(Fore.YELLOW + "  Hosted on a cloud/datacenter network")

        tls = profile.get("tls", {})
        if tls:
            print(Fore.GREEN + "\n[TLS Certificate]")
            print(f"  Subject: {tls.get('subject_cn', '')}")
            print(f"  Issuer:  {tls.get('issuer_org') or tls.get('issuer_cn', '')}")
            print(f"  Valid:   {tls.get('not_before', '')} → {tls.get('not_after', '')}"
                  + (f" ({tls.get('days_left')} days left)" if isinstance(tls.get("days_left"), int) else ""))
            print(f"  Protocol: {tls.get('protocol', '')} | Cipher: {tls.get('cipher', '')}")
            if tls.get("san"):
                print(f"  SANs:    {', '.join(tls['san'][:8])}")

        techs = profile.get("technologies", [])
        if techs:
            print(Fore.GREEN + "\n[Technologies]")
            by_category: dict = {}
            for tech in techs:
                by_category.setdefault(tech["category"], []).append(tech["name"])
            for category, names in by_category.items():
                print(f"  {category.title():<12} {', '.join(names)}")

        email = profile.get("email_security", {})
        if email:
            print(Fore.GREEN + "\n[Email Security]")
            spf = email.get("spf", {})
            dmarc = email.get("dmarc", {})
            print(f"  SPF:   {spf.get('record') or 'not published'}"
                  + (f"  ({spf.get('policy')})" if spf.get("policy") else ""))
            print(f"  DMARC: {dmarc.get('record') or 'not published'}"
                  + (f"  ({dmarc.get('policy_strength')})" if dmarc.get("policy_strength") else ""))

        subdomains = profile.get("subdomains", {})
        if subdomains:
            print(Fore.GREEN + f"\n[Subdomains] {subdomains.get('count', 0)} discovered")
            for name in subdomains.get("all", [])[:15]:
                print(f"  - {name}")
            remaining = subdomains.get("count", 0) - 15
            if remaining > 0:
                print(f"  … and {remaining} more")

        harvested = profile.get("harvested", {})
        if harvested and verbose:
            print(Fore.GREEN + "\n[Harvested Files]")
            for name, content in harvested.items():
                preview = (content[:200] + "…") if len(content) > 200 else content
                print(f"  --- {name} ---")
                for line in preview.splitlines()[:8]:
                    print(f"  {line}")

        findings = profile.get("findings", [])
        if findings:
            print(Fore.RED + f"\n[Security Findings] {len(findings)} total")
            counts = profile.get("severity_counts", {})
            print(
                Fore.YELLOW
                + f"  High: {counts.get('HIGH', 0)}  Medium: {counts.get('MEDIUM', 0)}  "
                f"Low: {counts.get('LOW', 0)}  Info: {counts.get('INFO', 0)}"
                + Style.RESET_ALL
            )
            color_map = {
                "HIGH": Fore.RED,
                "MEDIUM": Fore.YELLOW,
                "LOW": Fore.BLUE,
                "INFO": Fore.CYAN,
            }
            for finding in findings:
                color = color_map.get(finding["severity"], Fore.WHITE)
                detail_line = f"\n        {finding['detail']}" if verbose and finding.get("detail") else ""
                print(color + f"  [{finding['severity']}] {finding['check']}" + detail_line + Style.RESET_ALL)
        else:
            print(Fore.GREEN + "\n[Security Findings] none at this level")

    @staticmethod
    def json_report(data: dict, output_path: str):
        payload = dict(data) if isinstance(data, dict) else data
        if isinstance(payload, dict) and "_meta" not in payload:
            payload["_meta"] = {
                "generated_by": "Nemesis Scanner",
                "version": VERSION,
                "author": "Erfan Nahidi",
                "license": "Personal project - all rights reserved",
            }
        _atomic_write(output_path, json.dumps(payload, indent=2, default=str))
        logger.info(f"JSON report saved to {output_path}")

    @staticmethod
    def csv_report(data: dict, output_path: str):
        import io
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow([
            "Proto/Port", "Service", "Product", "Version", "Finding Kind",
            "CVE", "CWE", "Classification", "Confidence", "Severity", "CVSS",
            "CVSS Vector", "EPSS %", "EPSS Score", "KEV", "Risk Score",
            "Description", "Evidence", "Exploit Links",
        ])
        for vulnerability in _unique_findings(data):
            ports = vulnerability.get("ports") or []
            ports_text = "; ".join(port for port in ports if port)
            service = vulnerability.get("detected_service") or (
                f"{ports_text} " if ports_text else ""
            )
            evidence = " | ".join(str(item) for item in (vulnerability.get("evidence") or []))
            exploit_links = "; ".join(
                exploit.get("url", "") for exploit in vulnerability.get("exploits", [])
            )
            writer.writerow([
                _csv_safe(ports_text),
                _csv_safe(service),
                _csv_safe(vulnerability.get("product", "")),
                _csv_safe(vulnerability.get("version", "")),
                _csv_safe(vulnerability.get("finding_kind", "vulnerability")),
                _csv_safe(vulnerability.get("cve", "")),
                _csv_safe(vulnerability.get("cwe", "")),
                _csv_safe(vulnerability.get("classification", "")),
                _csv_safe(vulnerability.get("confidence", "")),
                _csv_safe(vulnerability.get("severity", "")),
                _csv_safe(vulnerability.get("cvss_score", "")),
                _csv_safe(vulnerability.get("cvss_vector", "")),
                _csv_safe(vulnerability.get("epss_percentile", "")),
                _csv_safe(vulnerability.get("epss_score", "")),
                _csv_safe("YES" if vulnerability.get("kev") else ""),
                _csv_safe(vulnerability.get("risk_score", "")),
                _csv_safe(vulnerability.get("description", "")),
                _csv_safe(evidence),
                _csv_safe(exploit_links),
            ])
        _atomic_write(output_path, buffer.getvalue())
        logger.info(f"CSV report saved to {output_path}")

    @staticmethod
    def html_report(data: dict, output_path: str):
        if not HAS_JINJA:
            logger.warning("Jinja2 not installed, skipping HTML report.")
            return
        env = Environment(
            autoescape=True,
            loader=None,
        )
        template_str = """<!DOCTYPE html>
<html><head><title>Scan Report {{ target }}</title>
<style>body{font-family:Arial;margin:20px;}table{border-collapse:collapse;width:100%;margin-bottom:20px;}
th,td{border:1px solid #ddd;padding:8px;vertical-align:top;}th{background:#4CAF50;color:white;}
.critical{background:#ffcccc;} .high{background:#ffe6e6;} .medium{background:#fff3cd;} .low{background:#e2f0d9;} .info{background:#e3f2fd;}
.badge{display:inline-block;padding:1px 6px;border-radius:3px;font-size:11px;font-weight:bold;margin-right:4px;}
.badge-kev{background:#b71c1c;color:#fff;} .badge-epss{background:#263238;color:#fff;}
.badge-exploit{background:#e65100;color:#fff;} .badge-cwe{background:#546e7a;color:#fff;}
.badge-conf{background:#1b5e20;color:#fff;} .badge-likely{background:#ef6c00;color:#fff;} .badge-possible{background:#f9a825;color:#000;}
.summary{background:#f5f5f5;border-left:4px solid #b71c1c;padding:10px;margin:10px 0;}
</style></head><body>
<h1>Scan Report: {{ target }}</h1>
<p>OS: {{ os }} | Time: {{ timestamp }} | Scan complete: {{ scan_complete }}</p>
<div class="summary">
<strong>{{ summary.vulnerability_count | default(vulnerabilities|length) }}</strong> vulnerability finding(s)
({{ summary.unique_cve_count or (vulnerabilities|rejectattr('cve','equalto','') | list | length) }} unique CVE(s))
{% if observations %} &mdash; <strong>{{ observations|length }}</strong> configuration observation(s){% endif %}
{% if kev_count %} &mdash; <strong style="color:#b71c1c">{{ kev_count }} CVE(s) in CISA KEV</strong> (exploitation status, not target confirmation){% endif %}
</div>
<h2>Open Services</h2>
<table><tr><th>Proto/Port</th><th>Service</th><th>Product</th><th>Version</th></tr>
{% for s in raw_services %}
<tr><td>{{ s.proto }}/{{ s.port }}</td><td>{{ s.name }}</td><td>{{ s.product or '' }}</td><td>{{ s.version or '' }}</td></tr>
{% endfor %}
</table>
{% if vulnerabilities %}
<h2>Vulnerabilities (de-duplicated across ports/services)</h2>
<table><tr><th>Ports</th><th>Service</th><th>Product / Version</th><th>CVE</th><th>Classification</th><th>Severity</th><th>CVSS</th><th>EPSS</th><th>KEV</th><th>Description / Evidence</th></tr>
{% for v in vulnerabilities %}
  {% set sev = v.severity|lower %}
  <tr class="{{ sev }}">
    <td>{{ v.ports|join(', ') }}</td>
    <td>{{ v.detected_service or '' }}</td>
    <td>{{ v.product or '' }} {{ v.version or '' }}</td>
    <td>{{ v.cve }}</td>
    <td><span class="badge {{ 'badge-conf' if v.classification == 'confirmed' else ('badge-likely' if v.classification == 'likely' else 'badge-possible') }}">{{ v.classification }}</span><br><small>confidence {{ v.confidence }}</small></td>
    <td>{{ v.severity }}</td>
    <td>{{ v.cvss_score or 'N/A' }}</td>
    <td>{% if v.epss_percentile is not none %}{{ v.epss_percentile }}%{% else %}&mdash;{% endif %}</td>
    <td>{% if v.kev %}<span class="badge badge-kev">KEV</span>{% else %}&mdash;{% endif %}</td>
    <td>
      {{ v.description }}
      {% if v.cwe %}<br><span class="badge badge-cwe">{{ v.cwe }}</span>{% endif %}
      {% if v.cvss_vector %}<br><small>Vector: {{ v.cvss_vector }}</small>{% endif %}
      {% if v.exploitdb_url %}<br><a href="{{ v.exploitdb_url }}">Exploit-DB search</a>{% endif %}
      {% for e in v.exploits %}<br><a href="{{ e.url }}">{{ e.title }}</a>{% endfor %}
      {% if v.evidence %}<br><small>Evidence: {{ v.evidence|join(' | ') }}</small>{% endif %}
      {% if v.classification_reason %}<br><small>Reason: {{ v.classification_reason }}</small>{% endif %}
    </td>
  </tr>
  {% endfor %}
</table>
{% endif %}
{% if observations %}
<h2>Configuration Observations (not CVE matches)</h2>
<table><tr><th>Ports</th><th>Service</th><th>Severity</th><th>Observation</th></tr>
{% for v in observations %}
  <tr class="{{ v.severity|lower }}">
    <td>{{ v.ports|join(', ') }}</td>
    <td>{{ v.detected_service or '' }}</td>
    <td>{{ v.severity }}</td>
    <td>{{ v.description }}</td>
  </tr>
  {% endfor %}
</table>
{% endif %}
<h2>Attack Surface Modules</h2>
{% for mod, svcs in modules.items() %}{% if svcs %}
<h3>{{ mod }}</h3><ul>{% for s in svcs %}<li>{{ s }}</li>{% endfor %}</ul>
{% endif %}{% endfor %}
<footer style="margin-top:30px;color:#888;font-size:11px;border-top:1px solid #ddd;padding-top:8px;">
Generated by Nemesis Scanner v{{ report_version }} &mdash; &copy; 2026 Erfan Nahidi. Personal project, all rights reserved.
</footer>
</body></html>"""
        vulnerabilities, observations = _split_findings(_unique_findings(data))
        summary = data.get("summary") or {}
        kev_count = sum(1 for finding in vulnerabilities if finding.get("kev"))
        rendered = env.from_string(template_str).render(
            target=data["target"],
            os=data.get("os", ""),
            timestamp=data["timestamp"],
            raw_services=data.get("raw_services", []),
            modules=data.get("modules", {}),
            vulnerabilities=vulnerabilities,
            observations=observations,
            summary=summary,
            scan_complete=(data.get("scan_status") or {}).get("complete", False),
            kev_count=kev_count,
            report_version=VERSION,
        )
        _atomic_write(output_path, rendered)
        logger.info(f"HTML report saved to {output_path}")

    @staticmethod
    def send_email(data: dict, smtp_config: dict):
        try:
            vulnerabilities, observations = _split_findings(_unique_findings(data))
            message = EmailMessage()
            message["Subject"] = (
                f"⚡ Scan Report for {data['target']} – "
                f"{len(vulnerabilities)} vulnerabilities, {len(observations)} observations"
            )
            message["From"] = smtp_config["from"]
            message["To"] = smtp_config["to"]
            body = f"OS: {data.get('os')}\n\nServices:\n"
            body += "\n".join(data.get("services") or [])
            if vulnerabilities:
                body += "\n\nVULNERABILITIES (de-duplicated):\n"
                for vulnerability in sorted(vulnerabilities, key=_sort_key):
                    body += (
                        f"  - [{vulnerability.get('classification', 'possible')}] "
                        f"[{vulnerability.get('severity', '')}] "
                        f"{vulnerability.get('description', '')} "
                        f"({vulnerability.get('cve', '')})"
                        f" ports={', '.join(vulnerability.get('ports') or []) or 'n/a'}\n"
                    )
                    if vulnerability.get("classification_reason"):
                        body += f"      Reason: {vulnerability['classification_reason']}\n"
            if observations:
                body += "\n\nCONFIGURATION OBSERVATIONS (not CVE matches):\n"
                for observation in observations:
                    body += (
                        f"  - [{observation.get('severity', '')}] "
                        f"{observation.get('description', '')}\n"
                    )
            message.set_content(body)
            context = ssl.create_default_context()
            with smtplib.SMTP(smtp_config["server"], smtp_config["port"]) as smtp:
                smtp.ehlo()
                smtp.starttls(context=context)
                smtp.login(smtp_config["user"], smtp_config["password"])
                smtp.send_message(message)
            logger.info("Email sent successfully.")
        except Exception as error:
            logger.error(f"Email failed: {error}")

    @staticmethod
    def slack_webhook(data: dict, webhook_url: str):
        import requests

        if not str(webhook_url or "").lower().startswith("https://"):
            logger.warning("Slack webhook must be an https:// URL; notification skipped.")
            return
        blocks = [
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*⚡ Scan Report for {data['target']}*\nOS: {data.get('os')}",
                },
            },
            {"type": "divider"},
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "Services:\n" + "\n".join(f"• {service}" for service in data.get("services") or []),
                },
            },
        ]
        if data.get("vulnerabilities"):
            vulnerabilities, observations = _split_findings(_unique_findings(data))
            vulnerability_text = "⚠️ *Vulnerabilities:*\n"
            for vulnerability in vulnerabilities[:10]:
                vulnerability_text += (
                    f"  - [{vulnerability.get('classification', '')}] "
                    f"[{vulnerability.get('severity', '')}] "
                    f"{vulnerability.get('description', '')} ({vulnerability.get('cve', '')})\n"
                )
            if len(vulnerabilities) > 10:
                vulnerability_text += f"  … and {len(vulnerabilities) - 10} more\n"
            if observations:
                vulnerability_text += (
                    f"\n*Configuration observations:* {len(observations)} "
                    f"(not CVE matches)\n"
                )
            blocks.append({
                "type": "section",
                "text": {"type": "mrkdwn", "text": vulnerability_text[:3000]},
            })
        payload = {"text": f"Scan complete: {data['target']}", "blocks": blocks}
        try:
            response = requests.post(webhook_url, json=payload, timeout=10)
            if response.status_code == 200:
                logger.info("Slack notification sent.")
            else:
                logger.warning(f"Slack webhook failed: {response.status_code}")
        except Exception as error:
            logger.error(f"Slack error: {error}")