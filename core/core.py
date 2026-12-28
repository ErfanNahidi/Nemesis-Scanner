#!/usr/bin/env python3
# =============================================================================
#  Nemesis Scanner 4.2.0 - Copyright (c) 2026 Erfan Nahidi
#  Author: Erfan Nahidi | https://github.com/ErfanNahidi/Nemesis-Scanner
#  Personal project of Erfan Nahidi. All rights reserved.
#  Do not remove this notice. Redistribution without written permission
#  from the author is prohibited. See LICENSE for terms.
#  Use only on systems you own or have explicit written permission to test.
# =============================================================================

import logging
import asyncio
import concurrent.futures
import ipaddress
import os
import socket
import ssl
from typing import Dict, List, Optional, Any, Tuple
from collections import defaultdict
from datetime import datetime

from .vulnerability import (
    lookup_local_vulnerabilities,
    lookup_nvd_vulnerabilities,
    search_exploits_vulners,
)
from .vulnerability.online import enrich_with_epss_kev, _has_vulners_key


# ---------------------------------------------------------------------------
# Constants & Configuration
# ---------------------------------------------------------------------------
VERSION = "4.2.0"
AUTHOR = "Erfan Nahidi"

EXPLOITDB_SEARCH = "https://www.exploit-db.com/search?cve="

# Attack Surface Modules (service-based, OS-agnostic)
MODULE_PORTS = {
    "DHCP Attacker":       {"ports": [67, 68],          "proto": "udp"},
    "DNS Attacker":        {"ports": [53],              "proto": "tcp"},
    "AD Attacker":         {"ports": [389,636,88,464,3268,3269,135,139],"proto": "tcp"},
    "SMB Attacker":        {"ports": [445,139],         "proto": "tcp"},
    "SNMP Sniffinger":     {"ports": [161,162],         "proto": "udp"},
    "DoS Amplification":   {"ports": [19,123,520,1900,11211],"proto": "udp"},
    "Install & Update":    {"ports": [8530,8531,5985,5986,3389,80,443],"proto": "tcp"},
    "Print Spooler":       {"ports": [515, 9100],       "proto": "tcp"},
    "LDAP Signing":        {"ports": [389, 636],        "proto": "tcp"},
    "MSSQL Attacker":      {"ports": [1433],            "proto": "tcp"},
    "Kerberos Attacker":   {"ports": [88],              "proto": "tcp"},
    "WinRM Attacker":      {"ports": [5985,5986],       "proto": "tcp"},
    "RDP Attacker":        {"ports": [3389],            "proto": "tcp"},
    "FTP / SSH Brute":     {"ports": [21,22],           "proto": "tcp"},
    "HTTP(S) Exploitation": {"ports": [80,443,8080,8443], "proto": "tcp"},
}

# Port lists
QUICK_TCP = [21,22,23,25,53,80,88,110,111,135,139,143,389,443,445,464,587,593,636,
             993,995,1433,1723,3268,3269,3306,3389,5432,5900,5985,5986,8080,8443,8530,8531,
             9090,10000]
QUICK_UDP = [53,161,162,67,68,123,520,1900,11211]   # now from constant
FULL_TCP_RANGE = (1, 65535)
FULL_UDP_PORTS = [53,67,68,69,123,135,137,138,139,161,162,445,500,514,520,1194,1900,4500,5353,11211]

# Turbo scan ports (top critical ports, cross-platform)
TURBO_TCP = [21,22,80,443,445,135,139,3389,5985,5986,8080,8443,1433,3306,5900]
TURBO_UDP = [53,161,162,67,68,123]

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logger = logging.getLogger("NemesisScanner")

def _load_python_nmap():
    """Import python-nmap lazily; the CLI menus must start even without it.

    Depending on how the package was installed its top-level module is either
    ``nmap`` (classic) or ``python_nmap``; both expose ``PortScanner``.
    """
    try:
        import nmap
        return nmap
    except ImportError:
        pass
    try:
        from python_nmap import nmap
        return nmap
    except ImportError:
        raise SystemExit(
            "python-nmap is missing. Install dependencies with: "
            "python -m pip install -r requirements.txt"
        )

def configure_logging(verbose: bool = False) -> None:
    """Attach a console handler once and silence noisy third-party loggers."""
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter('%(asctime)s [%(levelname)s] %(message)s'))
    if not logger.handlers:
        logger.addHandler(handler)
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.propagate = False
    for name in ("urllib3", "requests", "requests.packages.urllib3"):
        logging.getLogger(name).setLevel(logging.DEBUG if verbose else logging.WARNING)

def _is_root() -> bool:
    """Return True when the process can use privileged Nmap scan types."""
    if os.name == "nt":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return getattr(os, "geteuid", lambda: 1)() == 0

def get_exploitdb_links(cve_id: str) -> str:
    """Return a search URL for Exploit-DB."""
    return f"{EXPLOITDB_SEARCH}{cve_id}"

# ---------------------------------------------------------------------------
# Deep inspection helpers (active probing without nmap scripts)
# ---------------------------------------------------------------------------
def check_ftp_anonymous(host: str, port: int, timeout: float = 5.0) -> Optional[str]:
    """Try anonymous FTP login. Returns success message or None."""
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.settimeout(timeout)
        banner = s.recv(1024).decode(errors="ignore")
        s.sendall(b"USER anonymous\r\n")
        resp = s.recv(1024).decode(errors="ignore")
        if "331" in resp or "230" in resp:
            s.sendall(b"PASS anonymous\r\n")
            resp2 = s.recv(1024).decode(errors="ignore")
            if "230" in resp2:
                s.close()
                return "Anonymous FTP login allowed (full access)"
            elif "331" in resp2:
                s.close()
                return "Anonymous FTP login accepted, password required"
        s.close()
    except Exception:
        pass
    return None

def check_http_security_headers(host: str, port: int, use_ssl: bool = False, timeout: float = 5.0) -> List[str]:
    """Check for missing HTTP security headers. Returns list of issues."""
    issues = []
    try:
        if use_ssl:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(socket.create_connection((host, port), timeout=timeout), server_hostname=host)
        else:
            s = socket.create_connection((host, port), timeout=timeout)
        s.settimeout(timeout)
        s.sendall(f"GET / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        s.close()
        headers_str = data.split(b"\r\n\r\n")[0].decode(errors="ignore") if b"\r\n\r\n" in data else ""
        headers = {}
        for line in headers_str.split("\r\n")[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        # Check headers
        if "strict-transport-security" not in headers:
            issues.append("Missing HSTS header (Strict-Transport-Security)")
        if "x-frame-options" not in headers:
            issues.append("Missing X-Frame-Options header")
        if "x-content-type-options" not in headers:
            issues.append("Missing X-Content-Type-Options header")
        if "content-security-policy" not in headers:
            issues.append("Missing Content-Security-Policy header")
        if "x-xss-protection" not in headers:
            issues.append("Missing X-XSS-Protection header")
    except Exception:
        pass
    return issues

def check_tls_weaknesses(host: str, port: int, timeout: float = 5.0) -> List[str]:
    """Check for weak TLS versions, self-signed cert, expired cert."""
    issues = []
    weak_versions = [
        ("TLSv1", ssl.TLSVersion.TLSv1),
        ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ]
    for name, version in weak_versions:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
            ctx.maximum_version = version
            s = ctx.wrap_socket(
                socket.create_connection((host, port), timeout=timeout),
                server_hostname=host,
            )
            s.close()
            issues.append(f"Weak protocol enabled: {name}")
        except (ssl.SSLError, OSError):
            continue
        except Exception:
            continue
    issues.extend(_certificate_issues(host, port, timeout))
    return issues

def _certificate_issues(host: str, port: int, timeout: float) -> List[str]:
    """Report expired and self-signed certificates.

    A verifying context is used first so trust problems are visible; when the
    chain does not verify, the certificate is re-fetched without verification so
    expiry and self-signed state can still be reported.
    """
    issues = []
    cert = None
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        s = ctx.wrap_socket(
            socket.create_connection((host, port), timeout=timeout),
            server_hostname=host,
        )
        cert = s.getpeercert()
        s.close()
    except ssl.SSLCertVerificationError as error:
        issues.append(f"Untrusted certificate: {error.verify_message}")
        cert = _get_cert_without_verification(host, port, timeout)
    except Exception:
        return issues
    if not cert:
        return issues
    issues.extend(_describe_cert(cert))
    return issues

def _get_cert_without_verification(host: str, port: int, timeout: float) -> Optional[dict]:
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(
            socket.create_connection((host, port), timeout=timeout),
            server_hostname=host,
        )
        cert = s.getpeercert()
        s.close()
        return cert
    except Exception:
        return None

def _describe_cert(cert: dict) -> List[str]:
    issues = []
    not_after = cert.get("notAfter")
    if not_after and _cert_expired(not_after):
        issues.append("Certificate has expired")
    issuer = cert.get("issuer")
    subject = cert.get("subject")
    if issuer and subject and issuer == subject:
        issues.append("Self-signed certificate")
    return issues

def _cert_expired(not_after: str) -> bool:
    try:
        expire_date = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
    except (ValueError, TypeError):
        return False
    return expire_date < datetime.now()


# ---------------------------------------------------------------------------
# SNMP probe (real BER-encoded GetRequest; no external dependency)
# ---------------------------------------------------------------------------
def _ber_encode_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = b""
    while length:
        encoded = bytes([length & 0xFF]) + encoded
        length >>= 8
    return bytes([0x80 | len(encoded)]) + encoded


def _ber_encode(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _ber_encode_length(len(value)) + value


def _ber_encode_integer(value: int) -> bytes:
    if value == 0:
        return _ber_encode(0x02, b"\x00")
    encoded = b""
    while value:
        encoded = bytes([value & 0xFF]) + encoded
        value >>= 8
    if encoded[0] & 0x80:
        encoded = b"\x00" + encoded
    return _ber_encode(0x02, encoded)


def _ber_encode_oid(oid: str) -> bytes:
    parts = [int(p) for p in oid.split(".")]
    body = bytes([parts[0] * 40 + parts[1]])
    for part in parts[2:]:
        if part == 0:
            body += b"\x00"
            continue
        chunk = b""
        while part:
            chunk = bytes([(part & 0x7F) | (0x80 if chunk else 0)]) + chunk
            part >>= 7
        body += chunk
    return _ber_encode(0x06, body)


def _ber_encode_octet_string(value: str) -> bytes:
    return _ber_encode(0x04, value.encode())


def build_snmp_getrequest(community: str, oid: str = "1.3.6.1.2.1.1.1.0", request_id: int = 1) -> bytes:
    """Build an SNMPv1 GetRequest PDU for sysDescr.0 (or any OID)."""
    version = _ber_encode_integer(0)  # SNMPv1
    community_octets = _ber_encode_octet_string(community)
    pdu_body = (
        _ber_encode_integer(request_id)
        + _ber_encode_integer(0)  # error-status
        + _ber_encode_integer(0)  # error-index
        + _ber_encode(0x30, _ber_encode(0x30, _ber_encode_oid(oid) + _ber_encode(0x05, b"")))
    )
    pdu = _ber_encode(0xA0, pdu_body)
    message = _ber_encode(0x30, version + community_octets + pdu)
    return message


def check_snmp_community(host: str, port: int = 161, community: str = "public", timeout: float = 3.0) -> Optional[str]:
    """Send a real SNMPv1 GetRequest; return a finding when the community works."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(build_snmp_getrequest(community), (host, port))
        data, _ = sock.recvfrom(4096)
        sock.close()
    except (socket.timeout, OSError):
        return None
    if not data or len(data) < 4:
        return None
    # A response means the community string was accepted (no auth in SNMPv1/v2c)
    sys_descr = _parse_snmp_response(data)
    if sys_descr is None:
        return None
    return f"SNMP community '{community}' accepted (sysDescr: {sys_descr[:80]})"


_COMMON_COMMUNITIES = ("public", "private", "cisco", "admin", "community")


def check_snmp_weak_communities(host: str, port: int = 161, timeout: float = 2.0) -> List[str]:
    """Probe the handful of default community strings that indicate misconfiguration."""
    findings = []
    for community in _COMMON_COMMUNITIES:
        result = check_snmp_community(host, port, community, timeout)
        if result:
            findings.append(result)
            break  # one working default community is enough to report
    return findings


def _parse_snmp_response(data: bytes) -> Optional[str]:
    """Extract the OCTET STRING value from a simple SNMP GetResponse (sysDescr).

    Walks BER TLVs with proper multi-byte length handling and returns the first
    OCTET STRING that looks like text (skips the community echo, which appears
    before the response PDU).
    """
    def read_length(blob: bytes, offset: int) -> Tuple[int, int]:
        first = blob[offset]
        offset += 1
        if first < 0x80:
            return first, offset
        count = first & 0x7F
        length = 0
        for _ in range(count):
            length = (length << 8) | blob[offset]
            offset += 1
        return length, offset

    found_pdu = False
    try:
        offset = 0
        while offset < len(data) - 2:
            tag = data[offset]
            length, value_offset = read_length(data, offset + 1)
            if tag in (0x30, 0xA0):  # constructed types: descend into contents
                if tag == 0xA0:
                    found_pdu = True
                offset = value_offset
                continue
            if tag == 0x04 and found_pdu and length > 0:
                candidate = data[value_offset : value_offset + length]
                if candidate and all(32 <= b < 127 or b in (9, 10, 13) for b in candidate):
                    text = candidate.decode(errors="ignore")
                    if text.strip():
                        return text
            offset = value_offset + max(length, 1)
    except Exception:
        pass
    return None


# ---------------------------------------------------------------------------
# Web hardening checks (cookies, methods, sensitive paths)
# ---------------------------------------------------------------------------
def _http_request(
    host: str,
    port: int,
    use_ssl: bool = False,
    method: str = "GET",
    path: str = "/",
    timeout: float = 5.0,
) -> Tuple[Dict[str, str], str, bytes]:
    """Perform one raw HTTP request; returns (headers, status_line, body)."""
    if use_ssl:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        sock = ctx.wrap_socket(socket.create_connection((host, port), timeout=timeout), server_hostname=host)
    else:
        sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    request = (
        f"{method} {path} HTTP/1.0\r\nHost: {host}\r\n"
        f"User-Agent: NemesisScanner/{VERSION}\r\nConnection: close\r\n\r\n"
    ).encode()
    sock.sendall(request)
    data = b""
    while True:
        try:
            chunk = sock.recv(4096)
        except (socket.timeout, OSError):
            break
        if not chunk:
            break
        data += chunk
        if len(data) > 262144:  # cap at 256 KiB
            break
    sock.close()
    header_blob, _, body = data.partition(b"\r\n\r\n")
    lines = header_blob.decode(errors="ignore").split("\r\n")
    status_line = lines[0] if lines else ""
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers.setdefault(key.strip().lower(), value.strip())
    return headers, status_line, body


def check_http_cookie_flags(host: str, port: int, use_ssl: bool = False, timeout: float = 5.0) -> List[str]:
    """Report session cookies missing HttpOnly or Secure attributes."""
    issues = []
    try:
        headers, _, _ = _http_request(host, port, use_ssl, timeout=timeout)
    except Exception:
        return issues
    cookie_header = headers.get("set-cookie", "")
    if not cookie_header:
        return issues
    cookies = [c.strip() for c in cookie_header.split("\n") if c.strip()] if "\n" in cookie_header else [cookie_header]
    for cookie in cookies:
        name = cookie.split("=", 1)[0].strip()
        lowered = cookie.lower()
        if "httponly" not in lowered:
            issues.append(f"Cookie '{name}' missing HttpOnly flag")
        if use_ssl and "secure" not in lowered:
            flags = cookie.split(";")
            has_secure = any("secure" in f.lower() for f in flags)
            if not has_secure:
                issues.append(f"Cookie '{name}' missing Secure flag over HTTPS")
    return issues


def check_http_dangerous_methods(host: str, port: int, use_ssl: bool = False, timeout: float = 5.0) -> List[str]:
    """Check whether dangerous HTTP methods (PUT/DELETE/TRACE) are enabled."""
    issues = []
    try:
        headers, _, _ = _http_request(host, port, use_ssl, timeout=timeout)
    except Exception:
        return issues
    allow = headers.get("allow", "")
    if allow:
        allowed = {m.strip().upper() for m in allow.split(",")}
        for method in ("PUT", "DELETE", "TRACE"):
            if method in allowed:
                issues.append(f"HTTP method {method} appears enabled (per Allow header)")
        return issues
    # Without an Allow header, probe OPTIONS ourselves for an allow-list answer
    try:
        options_headers, status_line, _ = _http_request(host, port, use_ssl, method="OPTIONS", timeout=timeout)
    except Exception:
        return issues
    options_allow = options_headers.get("allow", "")
    for method in ("PUT", "DELETE", "TRACE"):
        if method in options_allow.upper().split(", "):
            issues.append(f"HTTP method {method} enabled (OPTIONS probe)")
    return issues


_SENSITIVE_PATHS = [
    ("/.git/config", "Exposed Git repository metadata"),
    ("/.env", "Exposed environment configuration file"),
    ("/server-status", "Apache server-status page exposed"),
    ("/server-info", "Apache server-info page exposed"),
    ("/phpinfo.php", "PHP configuration disclosure (phpinfo)"),
    ("/.htaccess", "Exposed .htaccess file"),
    ("/wp-json/wp/v2/users", "WordPress user enumeration endpoint"),
    ("/actuator", "Spring Boot actuator endpoints exposed"),
    ("/actuator/env", "Spring Boot actuator environment exposed"),
    ("/console", "Administration console exposed"),
    ("/admin", "Administration page reachable"),
    ("/manager/html", "Tomcat manager application exposed"),
    ("/debug/default/view", "Django debug view exposed"),
    ("/elmah.axd", "ELMAH error log exposed"),
    ("/trace", "HTTP trace endpoint exposed"),
    ("/.DS_Store", "macOS directory metadata exposed"),
    ("/backup.zip", "Backup archive exposed"),
    ("/db.sql", "Database dump exposed"),
    ("/web.config", "ASP.NET configuration exposed"),
    ("/crossdomain.xml", "Permissive crossdomain policy file"),
    ("/clientaccesspolicy.xml", "Permissive Silverlight policy file"),
]


def check_sensitive_paths(
    host: str,
    port: int,
    use_ssl: bool = False,
    timeout: float = 4.0,
    paths: Optional[List[Tuple[str, str]]] = None,
) -> List[str]:
    """Probe a compact list of well-known sensitive paths (non-destructive GETs)."""
    issues = []
    for path, description in (paths or _SENSITIVE_PATHS):
        try:
            _, status_line, body = _http_request(host, port, use_ssl, path=path, timeout=timeout)
        except Exception:
            continue
        if not status_line:
            continue
        status_code = status_line.split(" ")[1] if " " in status_line and len(status_line.split(" ")) > 1 else ""
        if status_code != "200":
            continue
        # Avoid flagging SPA catch-all routes: require actual content match heuristics
        lowered_body = body[:4096].decode(errors="ignore").lower()
        if path == "/.git/config" and "[core]" not in body[:512].decode(errors="ignore"):
            continue
        if path == "/.env" and "=" not in body[:512].decode(errors="ignore"):
            continue
        if path == "/phpinfo.php" and "php version" not in lowered_body:
            continue
        if path in ("/server-status", "/server-info") and "server status" not in lowered_body and "server information" not in lowered_body:
            continue
        if path == "/manager/html" and "tomcat" not in lowered_body:
            continue
        if path in ("/actuator", "/actuator/env") and '"_links"' not in body[:2048].decode(errors="ignore") and "activeprofiles" not in lowered_body:
            continue
        issues.append(f"{description} ({path})")
    return issues


def check_tls_cipher_suites(host: str, port: int, timeout: float = 5.0) -> List[str]:
    """Detect weak cipher suites and key exchange problems on a TLS service."""
    issues = []
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_ciphers("DEFAULT@SECLEVEL=0")
        sock = ctx.wrap_socket(socket.create_connection((host, port), timeout=timeout), server_hostname=host)
        cipher = sock.cipher()
        sock.close()
        if cipher:
            name = (cipher[0] or "").lower()
            weak_names = ("rc4", "des", "3des", "md5", "null", "export", "anon")
            if any(weak in name for weak in weak_names):
                issues.append(f"Weak cipher suite negotiated: {cipher[0]}")
    except Exception:
        pass
    return issues


def _finding(description: str, severity: str = "MEDIUM") -> Dict:
    return {
        "cve": "",
        "description": description,
        "cvss_score": None,
        "severity": severity,
        "exploit_available": False,
        "exploitdb_url": "",
        "exploits": [],
        "data_source": "deep_inspection",
    }


def run_deep_checks(target_ip: str, service: Dict) -> List[Dict]:
    """Perform active probing based on service name/port. Returns list of vulnerability-like dicts."""
    vulns = []
    port = service["port"]
    proto = service["proto"]
    name = service["name"].lower()

    # UDP service checks
    if proto == "udp":
        if port in (161, 162) or "snmp" in name:
            for finding_text in check_snmp_weak_communities(target_ip, port):
                vulns.append(_finding(finding_text, "HIGH"))
        return vulns

    # FTP
    if "ftp" in name or port == 21:
        anon = check_ftp_anonymous(target_ip, port)
        if anon:
            vulns.append(_finding(anon, "HIGH"))

    # HTTP/HTTPS hardening + exposure checks
    webish = (
        "http" in name
        or port in (80, 443, 8080, 8443, 8000, 8008, 8888, 9000, 9090, 3000, 5000)
    )
    if webish:
        use_ssl = port in (443, 8443) or "https" in name or "ssl" in service.get("product", "").lower()
        for issue in check_http_security_headers(target_ip, port, use_ssl):
            vulns.append(_finding(issue, "MEDIUM"))
        for issue in check_http_cookie_flags(target_ip, port, use_ssl):
            vulns.append(_finding(issue, "LOW"))
        for issue in check_http_dangerous_methods(target_ip, port, use_ssl):
            vulns.append(_finding(issue, "MEDIUM"))
        for issue in check_sensitive_paths(target_ip, port, use_ssl):
            vulns.append(_finding(issue, "HIGH"))
        if use_ssl:
            for issue in check_tls_weaknesses(target_ip, port):
                vulns.append(_finding(issue, "HIGH" if "weak" in issue.lower() or "expired" in issue.lower() else "MEDIUM"))
            for issue in check_tls_cipher_suites(target_ip, port):
                vulns.append(_finding(issue, "MEDIUM"))
    return vulns

# ---------------------------------------------------------------------------
# Core Scanner Class – Cross-Platform
# ---------------------------------------------------------------------------
class NemesisScanner:
    """Nemesis Scanner – deep service & vulnerability discovery for any OS."""

    def __init__(
        self,
        target: str,
        scan_mode: str = "quick",
        threads: int = 10,
        stealth: bool = False,
        vuln_check: bool = False,
        nmap_args_extra: str = "",
        nvd_api_key: str = None,
        vulners_api_key: str = None,
        aggressive: bool = False,
        turbo: bool = False,
        fragment: bool = False,
        source_port: int = None,
        spoof_mac: str = None,
        decoys: str = None,
        ttl: int = None,
        auth_check: bool = False,
        deep_inspect: bool = True,   # new: enable active deep checks
        skip_ping: bool = False,     # new: if True, do not add -Pn
        ipv6: bool = False,          # new: scan over IPv6
        vuln_source: str = "offline",
    ):
        self.target = target
        self.threads = threads
        self.stealth = stealth
        self.vuln_check = vuln_check
        if vuln_source not in {"offline", "online"}:
            raise ValueError("vuln_source must be 'offline' or 'online'")
        self.vuln_source = vuln_source
        self.nmap_extra = nmap_args_extra
        self.nvd_api_key = nvd_api_key
        self.vulners_api_key = vulners_api_key
        self.aggressive = aggressive
        self.fragment = fragment
        self.source_port = source_port
        self.spoof_mac = spoof_mac
        self.decoys = decoys
        self.ttl = ttl
        self.auth_check = auth_check
        self.deep_inspect = deep_inspect
        self.skip_ping = skip_ping
        self.ipv6 = ipv6

        # Turbo mode overrides scan_mode and forces insane speed
        self.turbo = turbo
        if turbo:
            self.scan_mode = "turbo"
        else:
            self.scan_mode = scan_mode.lower()

        self.nm = _load_python_nmap().PortScanner()
        self.scan_data = None
        self.os_info = "Unknown"
        self._target_ip = None  # will be resolved
        self._deep_check_cache = {}
        self._cve_cache = {}

    def _resolve_target(self) -> str:
        """Resolve target to IP; for IPv6 we rely on nmap -6."""
        try:
            return str(ipaddress.ip_address(self.target.strip()))
        except ValueError:
            pass
        try:
            return socket.gethostbyname(self.target)
        except socket.gaierror:
            logger.warning(f"Could not resolve {self.target}")
            return self.target

    def _build_port_spec(self) -> str:
        if self.scan_mode == "turbo":
            tcp = TURBO_TCP
            udp = TURBO_UDP
            return f"T:{','.join(map(str,tcp))},U:{','.join(map(str,udp))}"
        elif self.scan_mode == "quick":
            # Keep the quick mode intentionally fast and aligned with its advertised profile:
            # a small set of common service ports, plus a safe fallback to a wider range if
            # the host comes back empty.
            tcp = QUICK_TCP
            udp = QUICK_UDP
            return f"T:{','.join(map(str,tcp))},U:{','.join(map(str,udp))}"
        elif self.scan_mode == "common":
            udp = FULL_UDP_PORTS
            return f"T:1-1000,U:{','.join(map(str,udp))}"
        elif self.scan_mode == "full":
            udp = FULL_UDP_PORTS
            return f"T:1-65535,U:{','.join(map(str,udp))}"
        elif self.scan_mode == "custom":
            return ""  # rely on nmap_extra
        else:
            raise ValueError(f"Unknown scan mode: {self.scan_mode}")

    def _nmap_arguments(self) -> str:
        port_spec = self._build_port_spec()
        privileged = _is_root()
        args = []
        # ---------- IPv6 ----------
        if self.ipv6:
            args.append("-6")
        # ---------- Ping handling ----------
        if not self.skip_ping:
            args.append("-Pn")   # treat all hosts as online (recommended for single target)
        # ---------- Port specification ----------
        if port_spec:
            args.append(f"-p {port_spec}")

        # ---------- Turbo mode: insane speed ----------
        if self.turbo:
            args.append("-T5 --min-rate 10000 --max-rtt-timeout 100ms")
            args.append("--max-retries 0 --host-timeout 30s")
            args.append("-n")   # no DNS
            args.append("--min-parallelism 100 --max-parallelism 256")
            args.append("--max-scan-delay 0")
            args.append("-sS" if privileged else "-sT")  # SYN scan needs root; fall back to connect
            if self.vuln_check:
                args.append("-sV --version-intensity 2")
                args.append("--script vulners,vuln --script-timeout 30s")
            if self.fragment:
                args.append("-f")  # fragmentation also needs root, but let Nmap warn if not
            if self.nmap_extra:
                args.append(self.nmap_extra)
            return " ".join(args)

        # ---------- Standard modes ----------
        # Service version detection if vulnerability check is on (or always in common/full)
        if self.vuln_check or self.scan_mode in ("common", "full"):
            if self.scan_mode == "quick":
                args.append("-sV --version-intensity 3")  # lighter for quick
            else:
                args.append("-sV --version-intensity 5")
        if self.vuln_check:
            # Keep vulnerability scripts on the explicit deep path. The default quick/common
            # presets should not rely on a very aggressive wildcard script set that can yield
            # empty TCP results on hosts with restricted or filtered service exposure.
            if self.scan_mode in ("common", "full"):
                scripts = "vulners,vuln,smb-vuln-*,rdp-vuln-*,http-vuln-*,ssl-*"
                args.append(f"--script {scripts}")
            elif self.scan_mode == "quick":
                args.append("--script vuln --script-timeout 10s")
        # OS detection for non-quick (optional); requires root, so skip silently otherwise
        if self.scan_mode in ("common", "full", "custom") and privileged:
            args.append("-O --osscan-guess")

        # Timing & aggressiveness
        if self.stealth:
            args.append("-T2 --max-retries 2 --scan-delay 500ms --randomize-hosts")
            self.threads = min(self.threads, 2)
        elif self.aggressive:
            args.append("-T5 --min-rate 2000 --host-timeout 1m --max-rtt-timeout 500ms")
            args.append("--max-scan-delay 0")
        elif self.scan_mode == "quick":
            args.append("-T5 --min-rate 2500 --host-timeout 45s")
        else:
            args.append("-T4 --min-rate 800 --host-timeout 8m")

        # Evasion & advanced options (all need root; Nmap errors out clearly when missing)
        if self.fragment:
            args.append("-f")
        if self.source_port:
            args.append(f"--source-port {self.source_port}")
        if self.spoof_mac:
            args.append(f"--spoof-mac {self.spoof_mac}")
        if self.decoys:
            args.append(f"-D {self.decoys}")
        if self.ttl:
            args.append(f"--ttl {self.ttl}")

        if self.nmap_extra:
            args.append(self.nmap_extra)

        return " ".join(args)

    def _run_nmap(self, arguments: str) -> None:
        """Run one Nmap scan synchronously; caller wraps this in an executor."""
        self.nm.scan(self.target, arguments=arguments)

    def _primary_host(self) -> Optional[str]:
        """Return the Nmap host entry that represents the requested target.

        Single hosts are keyed by their address; IPv6 and resolved names are
        keyed differently, so fall back to the first host Nmap reported.
        """
        hosts = self.nm.all_hosts()
        if self.target in hosts:
            return self.target
        try:
            normalized = str(ipaddress.ip_address(self.target.strip()))
        except ValueError:
            normalized = None
        if normalized and normalized in hosts:
            return normalized
        return hosts[0] if len(hosts) == 1 else None

    def _fallback_arguments(self) -> str:
        """Safe unprivileged retry used when a preset returns no TCP services."""
        parts = ["-Pn", "-sT", "-p 1-1000", "-T4", "--max-retries 1", "--host-timeout 1m"]
        if self.ipv6:
            parts.append("-6")
        return " ".join(parts)

    async def run_scan_async(self):
        loop = asyncio.get_running_loop()
        nmap_args = self._nmap_arguments()
        logger.info(f"Scanning {self.target} with args: {nmap_args}")
        # Fix: remove sudo=True (not supported by python-nmap)
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            await loop.run_in_executor(pool, self._run_nmap, nmap_args)

        # Fallback for the false-empty result pattern: if a script-heavy quick scan finds host up
        # but no TCP services, retry with a safer port set and without aggressive NSE wildcard
        # script filters. This preserves the feature while avoiding misleading "No open services"
        # results on valid hosts.
        if self._primary_host() in self.nm.all_hosts():
            host_data = self.nm[self._primary_host()]
            tcp_data = host_data.get("tcp", {})
            if not tcp_data and self.scan_mode in ("quick", "common"):
                fallback_args = self._fallback_arguments()
                logger.warning(
                    "No TCP services returned for %s with the default preset; retrying with a safe fallback scan (%s)",
                    self.target,
                    fallback_args,
                )
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    await loop.run_in_executor(pool, self._run_nmap, fallback_args)

        if self._primary_host() in self.nm.all_hosts():
            self.scan_data = self.nm[self._primary_host()]
            os_matches = self.scan_data.get("osmatch", [])
            if os_matches:
                self.os_info = os_matches[0]["name"]
            # Resolve IP for deep checks
            addresses = self.scan_data.get("addresses", {})
            if "ip" in addresses:
                self._target_ip = addresses["ip"]
            elif "ipv6" in addresses:
                self._target_ip = addresses["ipv6"]
            if not self._target_ip:
                self._target_ip = self._resolve_target()
            logger.info(f"Scan complete. OS: {self.os_info}")
        else:
            logger.error(f"Host {self.target} not reachable.")
            self.scan_data = None

    def extract_services(self) -> List[Dict]:
        if not self.scan_data:
            return []
        tcp = self.scan_data.get("tcp", {})
        udp = self.scan_data.get("udp", {})
        services = []
        for proto, port_dict in [("tcp", tcp), ("udp", udp)]:
            for port, info in port_dict.items():
                if info["state"] in ("open", "open|filtered"):
                    services.append({
                        "port": port,
                        "proto": proto,
                        "name": info["name"],
                        "product": info.get("product", ""),
                        "version": info.get("version", ""),
                        "extrainfo": info.get("extrainfo", ""),
                        "script": info.get("script", {}),
                    })
        return services

    def get_static_vulns(self, service: Dict) -> List[Dict]:
        return lookup_local_vulnerabilities(
            service["name"],
            service.get("product", ""),
            service.get("version", ""),
        )

    def _service_cache_key(self, service: Dict) -> tuple:
        return (
            service.get("proto"),
            service.get("port"),
            service.get("name", ""),
            service.get("product", ""),
            service.get("version", ""),
            self.vuln_source,
        )

    async def _correlate_cves(self, service: Dict) -> List[Dict]:
        cache_key = self._service_cache_key(service)
        if cache_key in self._cve_cache:
            return self._cve_cache[cache_key]

        cves = []
        # Static vulns first
        static_vulns = self.get_static_vulns(service)
        cves.extend(static_vulns)

        if self.vuln_check:
            # Live NVD queries
            loop = asyncio.get_running_loop()
            live_cves = await loop.run_in_executor(
                None,
                lookup_nvd_vulnerabilities,
                service["name"],
                service.get("product", ""),
                service.get("version", ""),
                self.nvd_api_key,
                self.vuln_source == "online",
            )
            for lcve in live_cves:
                if not any(c["cve"] == lcve["cve"] for c in cves if c["cve"]):
                    cves.append(lcve)

        # Enrich with Vulners exploits
        for cve_entry in cves:
            if (
                self.vuln_source == "online"
                and cve_entry.get("cve")
                and (self.vulners_api_key or _has_vulners_key())
            ):
                exploits = await asyncio.get_running_loop().run_in_executor(
                    None,
                    search_exploits_vulners,
                    cve_entry["cve"],
                    self.vulners_api_key,
                )
                cve_entry["exploits"] = [{
                    "title": e.get("title", ""),
                    "url": e.get("href", ""),
                    "type": e.get("type", ""),
                } for e in exploits]
                if exploits:
                    cve_entry["exploit_available"] = True
            # Ensure exploitdb_url
            if "exploitdb_url" not in cve_entry:
                cve_entry["exploitdb_url"] = get_exploitdb_links(cve_entry.get("cve", ""))

        # Add nmap script output (from scan)
        for script_name, output in service.get("script", {}).items():
            if "vuln" in script_name.lower() and output:
                cves.append({
                    "cve": "",
                    "description": f"Script {script_name}: {output.strip()[:200]}",
                    "cvss_score": None,
                    "severity": "MEDIUM",
                    "exploit_available": False,
                    "exploitdb_url": "",
                    "exploits": [],
                })

        self._cve_cache[cache_key] = cves
        return cves

    async def _correlate_service(self, service: Dict):
        key = f"{service['proto']}/{service['port']} {service['name']} {service['product']} {service['version']}".strip()
        vulns = await self._correlate_cves(service)

        if self.deep_inspect and self._target_ip:
            deep_check_key = self._service_cache_key(service)
            if deep_check_key not in self._deep_check_cache:
                # Deep checks make blocking socket calls; keep them off the event loop.
                loop = asyncio.get_running_loop()
                self._deep_check_cache[deep_check_key] = await loop.run_in_executor(
                    None, run_deep_checks, self._target_ip, service
                )
            deep_vulns = self._deep_check_cache[deep_check_key]
            if deep_vulns:
                for dv in deep_vulns:
                    if not any(v.get("description") == dv["description"] for v in vulns):
                        dv.setdefault("exploits", [])
                        dv.setdefault("exploitdb_url", "")
                        vulns.append(dv)
        return key, vulns

    async def correlate_vulns(self, services: List[Dict]) -> Dict[str, List[Dict]]:
        if not services:
            return {}

        tasks = [self._correlate_service(svc) for svc in services]
        results = await asyncio.gather(*tasks)

        vuln_map = {}
        for key, vulns in results:
            if vulns:
                vuln_map[key] = vulns
        # Batch EPSS + KEV enrichment across all findings in one network pass
        all_findings = [f for vulns in vuln_map.values() for f in vulns]
        if self.vuln_check and self.vuln_source == "online" and any(f.get("cve") for f in all_findings):
            loop = asyncio.get_running_loop()
            enriched = await loop.run_in_executor(None, enrich_with_epss_kev, all_findings)
            # enrich_with_epss_kev mutates in place; map back is implicit
        return vuln_map

    def module_classification(self, services: List[Dict]) -> Dict[str, List[str]]:
        modules = defaultdict(list)
        for svc in services:
            port = svc["port"]
            proto = svc["proto"]
            for mod, info in MODULE_PORTS.items():
                if info["proto"] == proto and port in info["ports"]:
                    service_str = f"{proto}/{port} {svc['name']} {svc['product']} {svc['version']}".strip()
                    modules[mod].append(service_str)
        return modules

    async def full_analysis(self):
        await self.run_scan_async()
        if not self.scan_data:
            return None
        services = self.extract_services()
        vulns = await self.correlate_vulns(services)
        modules = self.module_classification(services)
        return {
            "target": self.target,
            "os": self.os_info,
            "timestamp": datetime.now().isoformat(),
            "services": [f"{s['proto']}/{s['port']} {s['name']} {s['product']} {s['version']}".strip()
                         for s in services],
            "modules": modules,
            "vulnerabilities": vulns,
            "raw_services": services,
        }

