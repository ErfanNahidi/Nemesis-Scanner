# =============================================================================
#  Nemesis Scanner 4.2.0 - Copyright (c) 2026 Erfan Nahidi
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
from email.message import EmailMessage

from .core import AUTHOR, VERSION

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


def _atomic_write(output_path: str, content: str) -> None:
    """Write via a temporary file so a crash never leaves a half-written report."""
    directory = os.path.dirname(os.path.abspath(output_path))
    os.makedirs(directory, exist_ok=True)
    temporary_path = f"{output_path}.tmp"
    with open(temporary_path, "w", encoding="utf-8") as output_file:
        output_file.write(content)
    os.replace(temporary_path, output_path)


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

        print(Fore.GREEN + "\n[Services]")
        for service in data["services"]:
            print(f"  {service}")
        if not data["services"]:
            print("  No open services found.")

        print(Fore.GREEN + "\n[Module Classification]")
        if data["modules"]:
            for module, services in data["modules"].items():
                if services:
                    print(Fore.MAGENTA + f"  {module}:")
                    for service in services:
                        print(f"    - {service}")
        else:
            print("  No modules matched.")

        if data.get("vulnerabilities"):
            print(Fore.RED + "\n[Vulnerabilities & Exploits]")
            total = sum(len(items) for items in data["vulnerabilities"].values())
            kev_count = sum(
                1
                for items in data["vulnerabilities"].values()
                for item in items
                if item.get("kev")
            )
            summary = f"  {total} finding(s)"
            if kev_count:
                summary += f"  |  {Fore.RED}{kev_count} known-exploited (CISA KEV){Fore.RED}"
            print(Fore.YELLOW + summary + Style.RESET_ALL)
            for service, vulnerabilities in data["vulnerabilities"].items():
                sorted_vulnerabilities = sorted(vulnerabilities, key=_sort_key)
                print(f"  {service}:")
                for vulnerability in sorted_vulnerabilities:
                    severity = str(vulnerability.get("severity", "UNKNOWN")).upper()
                    color = (
                        Fore.RED if severity == "CRITICAL"
                        else Fore.LIGHTRED_EX if severity == "HIGH"
                        else Fore.YELLOW if severity == "MEDIUM"
                        else Fore.BLUE
                    )
                    badges = []
                    if vulnerability.get("kev"):
                        badges.append("KEV")
                    if vulnerability.get("epss_percentile") is not None:
                        badges.append(f"EPSS {vulnerability['epss_percentile']}%")
                    if vulnerability.get("exploit_available"):
                        badges.append("EXPLOIT")
                    badge_text = f" [{'] ['.join(badges)}]" if badges else ""
                    print(color + f"    [{severity}] {vulnerability.get('description', '')}{badge_text}")
                    if vulnerability.get("cve"):
                        cvss_vector = vulnerability.get("cvss_vector") or ""
                        print(
                            Fore.YELLOW
                            + f"        CVE: {vulnerability['cve']} "
                            + f"(CVSS: {vulnerability.get('cvss_score', 'N/A')})  | "
                            + f"Exploit-DB: {vulnerability.get('exploitdb_url', '')}"
                        )
                        if cvss_vector:
                            print(Fore.YELLOW + f"        Vector: {cvss_vector}")
                        if vulnerability.get("cwe"):
                            print(Fore.YELLOW + f"        Weakness: {vulnerability['cwe']}")
                    for exploit in vulnerability.get("exploits", []):
                        print(Fore.MAGENTA + f"        Exploit: {exploit['title']} ({exploit['url']})")
                    if verbose and vulnerability.get("data_source"):
                        print(Fore.CYAN + f"        Source: {vulnerability['data_source']}")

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
            "Proto/Port", "Service", "Product", "Version", "CVE", "CWE",
            "Severity", "CVSS", "CVSS Vector", "EPSS %", "KEV",
            "Description", "Exploit Links",
        ])
        for service in data.get("raw_services", []):
            key = (
                f"{service['proto']}/{service['port']} {service['name']} "
                f"{service.get('product', '')} {service.get('version', '')}"
            ).strip()
            vulnerabilities = data.get("vulnerabilities", {}).get(key, [])
            if not vulnerabilities:
                writer.writerow([
                    _csv_safe(f"{service['proto']}/{service['port']}"),
                    _csv_safe(service["name"]),
                    _csv_safe(service.get("product", "")),
                    _csv_safe(service.get("version", "")),
                    "", "", "", "", "", "", "", "", "",
                ])
            else:
                for vulnerability in vulnerabilities:
                    exploit_links = "; ".join(
                        exploit.get("url", "") for exploit in vulnerability.get("exploits", [])
                    )
                    writer.writerow([
                        _csv_safe(f"{service['proto']}/{service['port']}"),
                        _csv_safe(service["name"]),
                        _csv_safe(service.get("product", "")),
                        _csv_safe(service.get("version", "")),
                        _csv_safe(vulnerability.get("cve", "")),
                        _csv_safe(vulnerability.get("cwe", "")),
                        _csv_safe(vulnerability.get("severity", "")),
                        _csv_safe(vulnerability.get("cvss_score", "")),
                        _csv_safe(vulnerability.get("cvss_vector", "")),
                        _csv_safe(vulnerability.get("epss_percentile", "")),
                        _csv_safe("YES" if vulnerability.get("kev") else ""),
                        _csv_safe(vulnerability.get("description", "")),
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
<style>body{font-family:Arial;margin:20px;}table{border-collapse:collapse;width:100%;}
th,td{border:1px solid #ddd;padding:8px;}th{background:#4CAF50;color:white;}
.vuln{color:red;}.exploit{color:darkorange;}
.critical{background:#ffcccc;} .high{background:#ffe6e6;} .medium{background:#fff3cd;} .low{background:#e2f0d9;}
.badge{display:inline-block;padding:1px 6px;border-radius:3px;font-size:11px;font-weight:bold;margin-right:4px;}
.badge-kev{background:#b71c1c;color:#fff;} .badge-epss{background:#263238;color:#fff;}
.badge-exploit{background:#e65100;color:#fff;} .badge-cwe{background:#546e7a;color:#fff;}
.summary{background:#f5f5f5;border-left:4px solid #b71c1c;padding:10px;margin:10px 0;}
</style></head><body>
<h1>Scan Report: {{ target }}</h1>
<p>OS: {{ os }} | Time: {{ timestamp }}</p>
{% if total_findings %}
<div class="summary">
<strong>{{ total_findings }}</strong> finding(s)
{% if kev_count %} &mdash; <strong style="color:#b71c1c">{{ kev_count }} known-exploited (CISA KEV)</strong>{% endif %}
{% if critical_count %} &mdash; {{ critical_count }} critical, {{ high_count }} high{% endif %}
</div>
{% endif %}
<h2>Open Services</h2>
<table><tr><th>Proto/Port</th><th>Service</th><th>Product</th><th>Version</th><th>Vulnerabilities</th></tr>
{% for s in raw_services %}
{% set key = (s.proto~'/'~s.port~' '~s.name~' '~(s.product or '')~' '~(s.version or '')).strip() %}
{% set vlist = vuln_map.get(key, []) %}
{% if vlist %}
  {% for v in vlist %}
  {% set sev = v.severity|lower %}
  <tr class="{{ sev }}">
    <td>{{ s.proto }}/{{ s.port }}</td>
    <td>{{ s.name }}</td>
    <td>{{ s.product or '' }}</td>
    <td>{{ s.version or '' }}</td>
    <td class="vuln">
      [{{ v.severity }}] {{ v.description }} ({{ v.cve }} CVSS:{{ v.cvss_score }})
      {% if v.kev %}<span class="badge badge-kev">KEV</span>{% endif %}
      {% if v.epss_percentile is not none %}<span class="badge badge-epss">EPSS {{ v.epss_percentile }}%</span>{% endif %}
      {% if v.exploit_available %}<span class="badge badge-exploit">EXPLOIT</span>{% endif %}
      {% if v.cwe %}<span class="badge badge-cwe">{{ v.cwe }}</span>{% endif %}
      {% if v.cvss_vector %}<br><small>Vector: {{ v.cvss_vector }}</small>{% endif %}
      <br><span class="exploit">Exploit-DB: <a href="{{ v.exploitdb_url }}">{{ v.exploitdb_url }}</a></span>
      {% for e in v.exploits %}
        <br><a href="{{ e.url }}">{{ e.title }}</a>
      {% endfor %}
    </td>
  </tr>
  {% endfor %}
{% else %}
  <tr>
    <td>{{ s.proto }}/{{ s.port }}</td>
    <td>{{ s.name }}</td>
    <td>{{ s.product or '' }}</td>
    <td>{{ s.version or '' }}</td>
    <td></td>
  </tr>
{% endif %}
{% endfor %}
</table>
<h2>Attack Surface Modules</h2>
{% for mod, svcs in modules.items() %}{% if svcs %}
<h3>{{ mod }}</h3><ul>{% for s in svcs %}<li>{{ s }}</li>{% endfor %}</ul>
{% endif %}{% endfor %}
<footer style="margin-top:30px;color:#888;font-size:11px;border-top:1px solid #ddd;padding-top:8px;">
Generated by Nemesis Scanner v{{ report_version }} &mdash; &copy; 2026 Erfan Nahidi. Personal project, all rights reserved.
</footer>
</body></html>"""
        all_findings = [
            finding
            for findings in data.get("vulnerabilities", {}).values()
            for finding in findings
        ]
        rendered = env.from_string(template_str).render(
            target=data["target"],
            os=data.get("os", ""),
            timestamp=data["timestamp"],
            raw_services=data.get("raw_services", []),
            modules=data.get("modules", {}),
            vuln_map=data.get("vulnerabilities", {}),
            total_findings=len(all_findings),
            kev_count=sum(1 for f in all_findings if f.get("kev")),
            critical_count=sum(1 for f in all_findings if f.get("severity") == "CRITICAL"),
            high_count=sum(1 for f in all_findings if f.get("severity") == "HIGH"),
            report_version=VERSION,
        )
        _atomic_write(output_path, rendered)
        logger.info(f"HTML report saved to {output_path}")

    @staticmethod
    def send_email(data: dict, smtp_config: dict):
        try:
            message = EmailMessage()
            message["Subject"] = (
                f"⚡ Scan Report for {data['target']} – "
                f"{sum(len(items) for items in data.get('vulnerabilities', {}).values())} vulns found"
            )
            message["From"] = smtp_config["from"]
            message["To"] = smtp_config["to"]
            body = f"OS: {data.get('os')}\n\nServices:\n"
            body += "\n".join(data["services"])
            if data.get("vulnerabilities"):
                body += "\n\nCRITICAL VULNERABILITIES:\n"
                for service, vulnerabilities in data["vulnerabilities"].items():
                    body += f"\n{service}:\n"
                    for vulnerability in vulnerabilities:
                        body += (
                            f"  - [{vulnerability.get('severity', '')}] "
                            f"{vulnerability['description']} ({vulnerability.get('cve', '')})\n"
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
                    "text": "Services:\n" + "\n".join(f"• {service}" for service in data["services"]),
                },
            },
        ]
        if data.get("vulnerabilities"):
            vulnerability_text = "⚠️ *Vulnerabilities:*\n"
            for service, vulnerabilities in list(data["vulnerabilities"].items())[:5]:
                vulnerability_text += f"\n*{service}*:\n"
                for vulnerability in vulnerabilities[:2]:
                    vulnerability_text += (
                        f"  - [{vulnerability.get('severity', '')}] "
                        f"{vulnerability['description']} ({vulnerability.get('cve', '')})\n"
                    )
            blocks.append({
                "type": "section",
                "text": {"type": "mrkdwn", "text": vulnerability_text},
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