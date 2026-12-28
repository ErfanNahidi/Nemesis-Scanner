# =============================================================================
#  Nemesis Scanner 4.2.0 - Copyright (c) 2026 Erfan Nahidi
#  Author: Erfan Nahidi | https://github.com/ErfanNahidi/Nemesis-Scanner
#  Personal project of Erfan Nahidi. All rights reserved.
#  Do not remove this notice. Redistribution without written permission
#  from the author is prohibited. See LICENSE for terms.
# =============================================================================
"""Correlate scattered findings into attack-chain narratives.

A list of 40 findings overwhelms everyone. Three sentences explaining how the
findings combine into a realistic path - and what breaks the chain - is what
drives remediation. The rules below are deterministic pattern matches over the
finding categories this scanner already produces.
"""
import re
from typing import Dict, List


# Each rule: (chain_id, title, required_pattern, severity, narrative_template)
# Patterns are matched against "check" + "description" text, lowercased.
_CHAIN_RULES = [
    {
        "id": "initial_access_web",
        "title": "Exposed management interface reachable from the web",
        "any_of": [
            "administration console", "tomcat manager", "jenkins exposed",
            "swagger", "api specification", "spring boot actuator",
            "wordpress login", "administration page",
        ],
        "boost_if": ["default credentials", "missing hsts", "missing content-security-policy"],
        "severity": "HIGH",
        "narrative": (
            "A management or administration interface is reachable from the network. "
            "These panels frequently suffer from default credentials, missing MFA, or "
            "unpatched CVEs, and are one of the most common ways attackers get in. "
            "Restrict access by VPN/IP allowlist and enforce MFA."
        ),
    },
    {
        "id": "credential_exposure",
        "title": "Sensitive files that leak credentials or internals",
        "any_of": [
            "exposed git repository", "exposed environment file", "exposed .htpasswd",
            "database dump", "backup archive", "spring boot heap dump",
            "asp.net configuration exposed",
        ],
        "boost_if": [],
        "severity": "CRITICAL",
        "narrative": (
            "Files intended to stay private are downloadable. Git metadata, .env files, "
            "and heap dumps routinely contain database passwords, API keys, and session "
            "secrets - immediate credential rotation is required, not just removal."
        ),
    },
    {
        "id": "anonymous_service",
        "title": "Anonymous access to a file or monitoring service",
        "any_of": [
            "anonymous ftp", "snmp community", "server-status", "server-info",
            "php configuration disclosure", "elasticsearch exposed",
        ],
        "boost_if": [],
        "severity": "HIGH",
        "narrative": (
            "A service answers unauthenticated requests. Anonymous FTP, default SNMP "
            "communities, and status pages disclose usernames, file listings, or full "
            "configuration - free reconnaissance for an attacker."
        ),
    },
    {
        "id": "legacy_remote_access",
        "title": "Legacy remote-access protocols still listening",
        "any_of": ["telnet", "rlogin", "vnc", "rdp", "x11"],
        "boost_if": ["weak cipher", "no encryption"],
        "severity": "MEDIUM",
        "narrative": (
            "Legacy remote-access services are exposed. Telnet and unencrypted VNC send "
            "keystrokes and screen contents in plaintext; even RDP on the open internet "
            "sees constant brute-force attempts. Replace with SSH/VPN-gated access."
        ),
    },
    {
        "id": "email_spoofing_chain",
        "title": "Domain can be spoofed for phishing",
        "any_of": ["no spf", "no dmarc", "spf ends with a permissive", "dmarc p=none"],
        "boost_if": [],
        "severity": "MEDIUM",
        "narrative": (
            "Email authentication is missing or monitor-only, so anyone can send mail that "
            "looks like it comes from this domain. This enables convincing phishing against "
            "customers and staff. Publish strict SPF (-all) and DMARC p=reject."
        ),
    },
    {
        "id": "tls_weakness_chain",
        "title": "Weak transport encryption",
        "any_of": ["weak protocol", "weak cipher", "certificate has expired", "self-signed", "untrusted certificate"],
        "boost_if": ["missing hsts"],
        "severity": "MEDIUM",
        "narrative": (
            "The TLS setup has weaknesses: obsolete protocols, weak ciphers, or certificate "
            "problems. Attackers can downgrade or impersonate connections. Enforce TLS 1.2+, "
            "modern cipher suites, and a valid certificate chain."
        ),
    },
    {
        "id": "dns_misconfig_chain",
        "title": "DNS leaks internal topology",
        "any_of": ["zone transfer", "dns zone transfer"],
        "boost_if": [],
        "severity": "HIGH",
        "narrative": (
            "DNS zone transfer is permitted, which hands an attacker the complete internal "
            "host inventory in one request. Restrict AXFR to trusted secondaries only."
        ),
    },
]


def _finding_text(finding: Dict) -> str:
    return " ".join([
        str(finding.get("check", "")),
        str(finding.get("description", "")),
    ]).lower()


def correlate_attack_chains(findings: List[Dict]) -> List[Dict]:
    """Group findings into attack-chain narratives with the evidence attached."""
    texts = [(finding, _finding_text(finding)) for finding in findings]
    chains: List[Dict] = []
    for rule in _CHAIN_RULES:
        matched = [f for f, text in texts if any(pattern in text for pattern in rule["any_of"])]
        if not matched:
            continue
        boosters = [
            f for f, text in texts
            if any(pattern in text for pattern in rule["boost_if"])
        ]
        chains.append({
            "id": rule["id"],
            "title": rule["title"],
            "severity": rule["severity"],
            "narrative": rule["narrative"],
            "evidence": [
                {
                    "check": f.get("check") or f.get("description", ""),
                    "severity": f.get("severity", ""),
                }
                for f in matched + boosters
            ],
            "finding_count": len(matched) + len(boosters),
        })
    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    chains.sort(key=lambda c: severity_rank.get(c["severity"], 4))
    return chains


def render_attack_chains(chains: List[Dict]) -> str:
    """Plain-language render of correlated attack chains."""
    if not chains:
        return "No multi-step attack patterns correlated from these findings."
    lines = []
    for index, chain in enumerate(chains, 1):
        lines.append(
            f"{index}. [{chain['severity']}] {chain['title']}"
        )
        lines.append(f"   {chain['narrative']}")
        for evidence in chain["evidence"][:4]:
            lines.append(f"   evidence: {evidence['check']}")
        lines.append("")
    return "\n".join(lines)
