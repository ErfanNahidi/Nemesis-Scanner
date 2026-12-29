#!/usr/bin/env python3
# =============================================================================
#  Nemesis Scanner 4.2.1 - Copyright (c) 2026 Erfan Nahidi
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
import shlex
import socket
import ssl
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional, Any, Tuple
from collections import defaultdict
from datetime import datetime

from .vulnerability import (
    lookup_local_vulnerabilities,
    lookup_nvd_vulnerabilities,
    search_exploits_vulners,
)
from .vulnerability.online import enrich_with_epss_kev, _has_vulners_key
from .vulnerability.matching import (
    CONFIRMED,
    LIKELY,
    POSSIBLE,
    classify_finding,
    extract_cve_ids,
    extract_version,
    index_unique_findings,
    normalize_cve_id,
    prioritize_finding,
)
from .vulnerability.cpe import normalize_product


# ---------------------------------------------------------------------------
# Constants & Configuration
# ---------------------------------------------------------------------------
VERSION = "4.2.1"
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
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.recv(1024)
            s.sendall(b"USER anonymous\r\n")
            resp = s.recv(1024).decode(errors="ignore")
            if "331" in resp or "230" in resp:
                s.sendall(b"PASS anonymous\r\n")
                resp2 = s.recv(1024).decode(errors="ignore")
                if "230" in resp2:
                    return "Anonymous FTP login allowed (full access)"
                if "331" in resp2:
                    return "Anonymous FTP login accepted, password required"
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
            raw = socket.create_connection((host, port), timeout=timeout)
            s = ctx.wrap_socket(raw, server_hostname=host)
        else:
            s = socket.create_connection((host, port), timeout=timeout)
        try:
            s.settimeout(timeout)
            s.sendall(f"GET / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            data = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
                if len(data) > 262144:
                    break
        finally:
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
            with ctx.wrap_socket(
                socket.create_connection((host, port), timeout=timeout),
                server_hostname=host,
            ) as s:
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
        with ctx.wrap_socket(
            socket.create_connection((host, port), timeout=timeout),
            server_hostname=host,
        ) as s:
            cert = s.getpeercert()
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
        with ctx.wrap_socket(
            socket.create_connection((host, port), timeout=timeout),
            server_hostname=host,
        ) as s:
            return s.getpeercert()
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
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(build_snmp_getrequest(community), (host, port))
            data, _ = sock.recvfrom(4096)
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
        raw = socket.create_connection((host, port), timeout=timeout)
        sock = ctx.wrap_socket(raw, server_hostname=host)
    else:
        sock = socket.create_connection((host, port), timeout=timeout)
    try:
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
    finally:
        try:
            sock.close()
        except OSError:
            pass
    header_blob, _, body = data.partition(b"\r\n\r\n")
    lines = header_blob.decode(errors="ignore").split("\r\n")
    status_line = lines[0] if lines else ""
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            key = key.strip().lower()
            value = value.strip()
            if key == "set-cookie" and key in headers:
                # Preserve every Set-Cookie header; clients can issue multiple.
                headers[key] = f"{headers[key]}\n{value}"
            else:
                headers[key] = value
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
        if method in {item.strip().upper() for item in options_allow.split(",")}:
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
    """Probe a compact list of well-known sensitive paths (non-destructive GETs).

    Probes run concurrently (bounded) so a slow path cannot dominate the scan.
    Results preserve the configured order.
    """
    issues: List[str] = []
    targets = list(paths or _SENSITIVE_PATHS)

    def probe(target: Tuple[str, str]) -> Optional[str]:
        path, description = target
        try:
            _, status_line, body = _http_request(host, port, use_ssl, path=path, timeout=timeout)
        except Exception:
            return None
        if not status_line:
            return None
        parts = status_line.split(" ")
        status_code = parts[1] if len(parts) > 1 else ""
        if status_code != "200":
            return None
        lowered_body = body[:4096].decode(errors="ignore").lower()
        if path == "/.git/config" and "[core]" not in body[:512].decode(errors="ignore"):
            return None
        if path == "/.env" and "=" not in body[:512].decode(errors="ignore"):
            return None
        if path == "/phpinfo.php" and "php version" not in lowered_body:
            return None
        if path in ("/server-status", "/server-info") and "server status" not in lowered_body and "server information" not in lowered_body:
            return None
        if path == "/manager/html" and "tomcat" not in lowered_body:
            return None
        if path in ("/actuator", "/actuator/env") and '"_links"' not in body[:2048].decode(errors="ignore") and "activeprofiles" not in lowered_body:
            return None
        return f"{description} ({path})"

    workers = min(8, len(targets))
    if workers <= 1:
        for target in targets:
            found = probe(target)
            if found:
                issues.append(found)
        return issues
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for found in pool.map(probe, targets):
            if found:
                issues.append(found)
    return issues


def check_tls_cipher_suites(host: str, port: int, timeout: float = 5.0) -> List[str]:
    """Detect weak cipher suites and key exchange problems on a TLS service."""
    issues = []
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_ciphers("DEFAULT@SECLEVEL=0")
        with ctx.wrap_socket(
            socket.create_connection((host, port), timeout=timeout), server_hostname=host
        ) as sock:
            cipher = sock.cipher()
        if cipher:
            name = (cipher[0] or "").lower()
            weak_names = ("rc4", "des", "3des", "md5", "null", "export", "anon")
            if any(weak in name for weak in weak_names):
                issues.append(f"Weak cipher suite negotiated: {cipher[0]}")
    except Exception:
        pass
    return issues


def _finding(description: str, severity: str = "MEDIUM") -> Dict:
    """Create a non-CVE configuration observation.

    Deep inspection probes (missing headers, exposed paths, weak TLS) are
    configuration findings, not CVE matches. They are tagged explicitly so the
    report can separate them from confirmed software vulnerabilities.
    """
    return {
        "cve": "",
        "description": description,
        "cvss_score": None,
        "severity": severity,
        "exploit_available": False,
        "exploitdb_url": "",
        "exploits": [],
        "data_source": "deep_inspection",
        "finding_kind": "configuration",
        "is_vulnerability": False,
        "classification": "possible",
        "confidence": 0.5,
        "evidence": ["active probe response"],
        "source": "deep_inspection",
    }


def _looks_like_script_error(text: str) -> bool:
    lowered = text.lower()
    markers = ("nmap error", "script error", "failed to", "error:", "exit status", "connection refused")
    return any(marker in lowered for marker in markers)


def _looks_like_noise(text: str) -> bool:
    lowered = text.lower()
    return any(marker in lowered for marker in ("script complete", "no results", "0 ports", "quit"))


def run_deep_checks(target_ip: str, service: Dict) -> List[Dict]:
    """Perform active probing based on service name/port.

    Independent checks run in a bounded thread pool; all results are
    configuration observations, not CVE matches. A slow or unreachable service
    never blocks unrelated checks indefinitely because each probe has its own
    timeout and the HTTP client caps response size.
    """
    vulns: List[Dict] = []
    port = service["port"]
    proto = service["proto"]
    name = service["name"].lower()

    # UDP service checks
    if proto == "udp":
        if port in (161, 162) or "snmp" in name:
            for finding_text in check_snmp_weak_communities(target_ip, port):
                vulns.append(_finding(finding_text, "HIGH"))
        return vulns

    def ftp_check() -> List[Dict]:
        anon = check_ftp_anonymous(target_ip, port)
        return [_finding(anon, "HIGH")] if anon else []

    # HTTP/HTTPS hardening + exposure checks
    webish = (
        "http" in name
        or port in (80, 443, 8080, 8443, 8000, 8008, 8888, 9000, 9090, 3000, 5000)
    )
    web_checks: Dict[str, callable] = {}
    if webish:
        use_ssl = port in (443, 8443) or "https" in name or "ssl" in service.get("product", "").lower()
        web_checks["headers"] = lambda: [
            _finding(issue, "MEDIUM") for issue in check_http_security_headers(target_ip, port, use_ssl)
        ]
        web_checks["cookies"] = lambda: [
            _finding(issue, "LOW") for issue in check_http_cookie_flags(target_ip, port, use_ssl)
        ]
        web_checks["methods"] = lambda: [
            _finding(issue, "MEDIUM") for issue in check_http_dangerous_methods(target_ip, port, use_ssl)
        ]
        web_checks["paths"] = lambda: [
            _finding(issue, "HIGH") for issue in check_sensitive_paths(target_ip, port, use_ssl)
        ]
        if use_ssl:
            web_checks["tls_versions"] = lambda: [
                _finding(issue, "HIGH" if "weak" in issue.lower() or "expired" in issue.lower() else "MEDIUM")
                for issue in check_tls_weaknesses(target_ip, port)
            ]
            web_checks["tls_ciphers"] = lambda: [
                _finding(issue, "MEDIUM") for issue in check_tls_cipher_suites(target_ip, port)
            ]

    tasks: List[tuple] = []
    if "ftp" in name or port == 21:
        tasks.append(("ftp", ftp_check))
    tasks.extend((label, fn) for label, fn in web_checks.items())

    if tasks:
        workers = min(6, len(tasks))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(fn): label for label, fn in tasks}
            for future in concurrent.futures.as_completed(futures):
                label = futures[future]
                try:
                    vulns.extend(future.result())
                except Exception as error:
                    # A failing probe must not abort the rest of the scan.
                    logger.debug("Deep check %s failed for %s:%s: %s", label, target_ip, port, error)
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

        self.nm = None
        self.scan_data = None
        self.os_info = "Unknown"
        self._target_ip = None  # will be resolved
        self._deep_check_cache = {}
        self._cve_cache = {}
        self._scan_notes: List[str] = []
        self._scan_complete = False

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

    @staticmethod
    def _strip_udp_ports(port_spec: str) -> str:
        """Drop ``U:`` entries so nmap scans only the TCP entries."""
        return ",".join(
            part for part in port_spec.split(",")
            if part and not part.upper().startswith("U:")
        )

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
            if privileged and "U:" in port_spec:
                # Nmap only scans the U: entries with -sU; without it warns
                # and skips that scan type entirely.
                args.append("-sU")
            elif not privileged:
                # Unprivileged UDP scans need raw sockets. Drop the U: entries
                # so nmap scans the TCP ports instead of scanning nothing.
                port_spec = self._strip_udp_ports(port_spec)
                notes = getattr(self, "_scan_notes", None)
                if notes is not None and "U:" in self._build_port_spec():
                    notes.append(
                        "UDP ports were not scanned: nmap UDP scans require root."
                    )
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

    def _nmap_command(self, arguments: str) -> List[str]:
        """Build an argv list for nmap, writing XML to stdout.

        Invoking nmap directly (instead of through python-nmap) lets the async
        scanner terminate the process on cancellation and avoids leaking a
        worker thread when a scan is aborted.
        """
        tokens = shlex.split(arguments)
        # Callers normally pass scan options only; make sure the target is
        # always part of the command. Accept full argument strings that already
        # include the target so older callers keep working without duplication.
        if self.target and self.target not in tokens:
            tokens.append(self.target)
        return ["nmap", *tokens, "-oX", "-"]

    @staticmethod
    def _parse_nmap_xml(xml_text: str) -> Optional[Dict]:
        """Convert nmap XML output into the internal scan_data structure."""
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            return None
        hosts = root.findall("host")
        if not hosts:
            return None
        host_el = hosts[0]
        status_el = host_el.find("status")
        status = status_el.get("state", "unknown") if status_el is not None else "unknown"
        if status != "up":
            return None
        addresses: Dict[str, str] = {}
        for address in host_el.findall("address"):
            addr_type = address.get("addrtype")
            addr_val = address.get("addr")
            if addr_type and addr_val:
                addresses[addr_type] = addr_val
        services: Dict[str, Dict[str, Dict]] = {}
        for proto in ("tcp", "udp"):
            ports: Dict[str, Dict] = {}
            for port_el in host_el.findall("ports/port"):
                if port_el.get("protocol") != proto:
                    continue
                portid = port_el.get("portid", "")
                state_el = port_el.find("state")
                service_el = port_el.find("service")
                scripts = {
                    script.get("id", ""): script.get("output", "") or ""
                    for script in port_el.findall("script")
                }
                ports[portid] = {
                    "state": state_el.get("state", "") if state_el is not None else "",
                    "name": service_el.get("name", "") if service_el is not None else "",
                    "product": service_el.get("product", "") if service_el is not None else "",
                    "version": service_el.get("version", "") if service_el is not None else "",
                    "extrainfo": service_el.get("extrainfo", "") if service_el is not None else "",
                    "tunnel": service_el.get("tunnel", "") if service_el is not None else "",
                    "script": scripts,
                }
            if ports:
                services[proto] = ports
        osmatch = [
            {"name": match.get("name", ""), "accuracy": match.get("accuracy", "")}
            for match in host_el.findall("os/osmatch")
        ]
        hostnames = [
            {"name": hostname.get("name", ""), "type": hostname.get("type", "")}
            for hostname in host_el.findall("hostnames/hostname")
        ]
        return {
            "status": {"state": status},
            "addresses": addresses,
            "hostnames": hostnames,
            "tcp": services.get("tcp", {}),
            "udp": services.get("udp", {}),
            "osmatch": osmatch,
        }

    def _run_nmap(self, arguments: str) -> None:
        """Synchronous nmap execution using the same XML parser (compat)."""
        import subprocess

        process = subprocess.run(
            self._nmap_command(arguments),
            capture_output=True,
            text=True,
        )
        if process.returncode != 0:
            raise RuntimeError(process.stderr.strip()[:500])
        parsed = self._parse_nmap_xml(process.stdout)
        if parsed is None:
            raise RuntimeError("nmap returned no responsive host")
        self.scan_data = parsed

    def _primary_host(self) -> Optional[str]:
        """Return the address of the scanned host, if known."""
        if not self.scan_data:
            return None
        addresses = self.scan_data.get("addresses", {})
        for key in ("ipv4", "ipv6"):
            if addresses.get(key):
                return addresses[key]
        return self.target

    def _fallback_arguments(self) -> str:
        """Safe unprivileged retry used when a preset returns no TCP services."""
        parts = ["-Pn", "-sT", "-p 1-1000", "-T4", "--max-retries 1", "--host-timeout 1m"]
        if self.ipv6:
            parts.append("-6")
        return " ".join(parts)

    async def _run_nmap_async(self, arguments: str) -> bool:
        """Run nmap asynchronously and parse its XML output.

        Cancellation kills the nmap process, so an aborted scan does not leave
        a child process or a blocked worker thread behind.
        """
        command = self._nmap_command(arguments)
        logger.debug("Running: %s", " ".join(command))
        try:
            process = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as error:
            logger.error("Could not start nmap: %s", error)
            self._scan_notes.append(f"nmap could not be started: {error}")
            return False
        try:
            stdout, stderr = await process.communicate()
        except asyncio.CancelledError:
            process.kill()
            await process.wait()
            raise
        if process.returncode != 0:
            logger.error("nmap exited with %s: %s", process.returncode, stderr.decode(errors="ignore")[:500])
            self._scan_notes.append(f"nmap exited with code {process.returncode}")
            return False
        parsed = self._parse_nmap_xml(stdout.decode(errors="ignore"))
        if parsed is None:
            logger.error("nmap produced no responsive host")
            self._scan_notes.append("nmap returned no responsive host")
            return False
        self.scan_data = parsed
        return True

    async def run_scan_async(self):
        nmap_args = self._nmap_arguments()
        logger.info(f"Scanning {self.target} with args: {nmap_args}")
        self.scan_data = None
        self._scan_complete = False

        if not await self._run_nmap_async(nmap_args):
            if self.scan_mode in ("quick", "common"):
                # A false-empty result is common on hosts with filtered or
                # restricted exposure; retry with a conservative connect scan.
                fallback_args = self._fallback_arguments()
                logger.warning(
                    "Default preset returned no services for %s; retrying with safe fallback (%s)",
                    self.target,
                    fallback_args,
                )
                if await self._run_nmap_async(fallback_args):
                    if self.scan_data and self.scan_data.get("tcp"):
                        self._scan_notes.append("Fallback scan used after empty/default result")
            if self.scan_data is None:
                logger.error(f"Host {self.target} not reachable or scan failed.")
                return

        if self.scan_mode in ("quick", "common") and not self.scan_data.get("tcp") and self.scan_data.get("udp"):
            # UDP-only evidence is still a result, but TCP emptiness deserves a
            # note rather than being reported as a full picture.
            self._scan_notes.append("No TCP services found; UDP results only")

        self._scan_complete = True
        self.os_info = "Unknown"
        os_matches = self.scan_data.get("osmatch", [])
        if os_matches:
            self.os_info = os_matches[0].get("name", "Unknown")
        addresses = self.scan_data.get("addresses", {})
        self._target_ip = addresses.get("ipv4") or addresses.get("ipv6") or self._resolve_target()
        logger.info(f"Scan complete. OS: {self.os_info}")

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

    @staticmethod
    def _annotate_finding(finding: Dict, service: Dict) -> Dict:
        """Attach detected product/version/service context to a finding.

        This context is used for deduplication and display; it does not
        influence the version decision, which was made with the same values.
        """
        vendor, cpe_product = normalize_product(service["name"], service.get("product", ""))
        finding.setdefault("vendor", vendor or "")
        finding.setdefault("product", service.get("product") or cpe_product or "")
        finding.setdefault("version", extract_version(service.get("version", "")) or "")
        finding.setdefault("detected_service", f"{service['proto']}/{service['port']} {service['name']}")
        finding.setdefault("detected_product", service.get("product", ""))
        finding.setdefault("detected_version", service.get("version", ""))
        return finding

    def _dedupe_findings(self, findings: List[Dict]) -> List[Dict]:
        """De-duplicate within a service, preferring authoritative sources."""
        unique: Dict[Any, Dict] = {}
        order: List[Any] = []
        priority = {
            "nvd_cpe": 0,
            "local_database": 1,
            "nvd_keyword_verified": 2,
            "local_cache_fallback": 3,
            "nse_script": 4,
            "deep_inspection": 5,
        }
        for raw in findings:
            finding = dict(raw)
            cve = normalize_cve_id(finding.get("cve"))
            if cve:
                key: Any = ("cve", cve.lower())
            else:
                text = " ".join(str(finding.get("description", "")).lower().split())
                key = ("observation", text[:160])
            if key not in unique:
                finding.setdefault("evidence", [])
                finding.setdefault("exploits", [])
                finding.setdefault("exploitdb_url", "")
                unique[key] = finding
                order.append(key)
                continue
            existing = unique[key]
            existing_priority = priority.get(existing.get("data_source"), 9)
            new_priority = priority.get(finding.get("data_source"), 9)
            evidence = list(existing.get("evidence") or [])
            for item in finding.get("evidence") or []:
                if item not in evidence:
                    evidence.append(item)
            existing["evidence"] = evidence
            if not existing.get("exploits") and finding.get("exploits"):
                existing["exploits"] = finding["exploits"]
            if not existing.get("exploit_available") and finding.get("exploit_available"):
                existing["exploit_available"] = True
            if not existing.get("exploitdb_url") and finding.get("exploitdb_url"):
                existing["exploitdb_url"] = finding["exploitdb_url"]
            if new_priority < existing_priority:
                for field in ("description", "severity", "cvss_score", "cvss_vector",
                              "classification", "confidence", "classification_reason",
                              "data_source", "source"):
                    if finding.get(field) not in (None, ""):
                        existing[field] = finding[field]
                existing["evidence"] = evidence
        return [unique[key] for key in order]

    def _script_findings(self, service: Dict) -> List[Dict]:
        """Turn NSE vuln-script output into evidence-backed findings.

        CVE identifiers extracted from the output become possible vulnerabilities
        (script evidence is not authoritative). Output without CVEs is kept as a
        configuration observation only when it looks like a real result, and
        script errors are discarded rather than reported as vulnerabilities.
        """
        results: List[Dict] = []
        for script_name, output in (service.get("script") or {}).items():
            if "vuln" not in script_name.lower() or not output:
                continue
            text = output.strip()
            if _looks_like_script_error(text):
                continue
            found = False
            for line in text.splitlines():
                line_cves = extract_cve_ids(line)
                if not line_cves:
                    continue
                found = True
                for cve in dict.fromkeys(line_cves):
                    results.append({
                        "cve": cve,
                        "description": f"NSE {script_name}: {line.strip()[:500]}",
                        "cvss_score": None,
                        "severity": "MEDIUM",
                        "exploit_available": False,
                        "exploitdb_url": f"https://www.exploit-db.com/search?cve={cve}",
                        "exploits": [],
                        "data_source": "nse_script",
                        "source": "nmap NSE script",
                        "evidence": [f"nmap script {script_name} output"],
                        "finding_kind": "vulnerability",
                        "is_vulnerability": True,
                        "classification": "possible",
                        "confidence": 0.45,
                        "classification_reason": "Identified by an Nmap vulnerability script; not independently verified.",
                    })
            if not found and not _looks_like_noise(text):
                results.append({
                    "cve": "",
                    "description": f"NSE {script_name} output: {text[:300]}",
                    "cvss_score": None,
                    "severity": "LOW",
                    "exploit_available": False,
                    "exploitdb_url": "",
                    "exploits": [],
                    "data_source": "nse_script",
                    "source": "nmap NSE script",
                    "evidence": [f"nmap script {script_name} output"],
                    "finding_kind": "configuration",
                    "is_vulnerability": False,
                    "classification": "possible",
                    "confidence": 0.35,
                    "classification_reason": "Script output without CVE identifiers; not a CVE confirmation.",
                })
        return results

    async def _correlate_cves(self, service: Dict) -> List[Dict]:
        cache_key = self._service_cache_key(service)
        if cache_key in self._cve_cache:
            return self._cve_cache[cache_key]

        findings: List[Dict] = []
        # Local advisories first
        findings.extend(self.get_static_vulns(service))

        if self.vuln_check:
            # Live NVD queries, already validated/filtered by lookup_nvd_vulnerabilities.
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
            findings.extend(live_cves)

        # NSE vulnerability script output
        findings.extend(self._script_findings(service))

        findings = self._dedupe_findings(findings)

        for finding in findings:
            self._annotate_finding(finding, service)

        # Enrich with Vulners exploits (online only). Exploits are references,
        # not proof of exploitability.
        for finding in findings:
            cve = normalize_cve_id(finding.get("cve"))
            if (
                self.vuln_source == "online"
                and cve
                and (self.vulners_api_key or _has_vulners_key())
            ):
                exploits = await asyncio.get_running_loop().run_in_executor(
                    None,
                    search_exploits_vulners,
                    cve,
                    self.vulners_api_key,
                )
                finding["exploits"] = [{
                    "title": e.get("title", ""),
                    "url": e.get("href", ""),
                    "type": e.get("type", ""),
                } for e in exploits]
                if exploits:
                    finding["exploit_available"] = True
                    finding.setdefault("evidence", []).append("Vulners exploit reference")
            if "exploitdb_url" not in finding:
                finding["exploitdb_url"] = get_exploitdb_links(cve) if cve else ""

        # Ensure every finding carries classification/provenance/evidence.
        vendor, cpe_product = normalize_product(service["name"], service.get("product", ""))
        version = service.get("version", "")
        for index, finding in enumerate(findings):
            if not finding.get("classification"):
                authoritative = finding.get("data_source") in ("nvd_cpe", "local_database")
                finding = classify_finding(
                    finding, version, vendor, cpe_product,
                    cve_verified=authoritative,
                )
                findings[index] = finding
            finding.setdefault("finding_kind", "vulnerability" if finding.get("cve") else "configuration")
            finding.setdefault("is_vulnerability", bool(finding.get("cve")) and finding.get("finding_kind") == "vulnerability")
            if finding.get("finding_kind") != "vulnerability":
                finding["is_vulnerability"] = False
            finding.setdefault("evidence", [])
            finding.setdefault("source", finding.get("data_source", "unknown"))
            if not finding.get("classification_reason"):
                finding["classification_reason"] = "Matched by product/version evidence."

        self._cve_cache[cache_key] = findings
        return findings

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
            deep_findings = self._deep_check_cache[deep_check_key]
            existing = {
                (normalize_cve_id(v.get("cve")).lower() if normalize_cve_id(v.get("cve")) else "obs:" + " ".join(str(v.get("description", "")).lower().split())[:120])
                for v in vulns
            }
            for deep in deep_findings:
                cve = normalize_cve_id(deep.get("cve"))
                key_id = cve.lower() if cve else "obs:" + " ".join(str(deep.get("description", "")).lower().split())[:120]
                if key_id in existing:
                    continue
                self._annotate_finding(deep, service)
                deep.setdefault("exploits", [])
                deep.setdefault("exploitdb_url", "")
                vulns.append(deep)
                existing.add(key_id)
        return key, vulns

    async def correlate_vulns(self, services: List[Dict]) -> Dict[str, List[Dict]]:
        """Correlate per-service findings. EPSS/KEV enrichment is batched after
        de-duplication in :meth:`_correlate_all` so each CVE is fetched once."""
        if not services:
            return {}
        tasks = [self._correlate_service(svc) for svc in services]
        results = await asyncio.gather(*tasks)
        vuln_map = {}
        for key, vulns in results:
            if vulns:
                vuln_map[key] = vulns
        return vuln_map

    def _build_summary(self, unique: List[Dict]) -> Dict[str, Any]:
        vulnerabilities = [
            finding for finding in unique
            if finding.get("finding_kind", "vulnerability") == "vulnerability"
            and finding.get("cve")
        ]
        observations = [f for f in unique if f not in vulnerabilities]
        by_classification = {CONFIRMED: 0, LIKELY: 0, POSSIBLE: 0}
        by_severity: Dict[str, int] = defaultdict(int)
        for finding in vulnerabilities:
            classification = finding.get("classification", POSSIBLE)
            if classification not in by_classification:
                classification = POSSIBLE
            by_classification[classification] += 1
            by_severity[str(finding.get("severity", "UNKNOWN")).upper()] += 1
        return {
            "total_findings": len(unique),
            "vulnerability_count": len(vulnerabilities),
            "configuration_observation_count": len(observations),
            "unique_cve_count": len({f["cve"] for f in vulnerabilities if f.get("cve")}),
            "by_classification": by_classification,
            "by_severity": dict(by_severity),
            "kev_count": sum(1 for f in vulnerabilities if f.get("kev")),
            "exploit_reference_count": sum(1 for f in vulnerabilities if f.get("exploit_available")),
        }

    async def _correlate_all(self, services: List[Dict]):
        """Correlate, de-duplicate across services, enrich and summarize.

        De-duplication happens before EPSS/KEV lookups so a CVE exposed on 80
        and 443 is fetched and scored once, with port evidence preserved.
        """
        vuln_map = await self.correlate_vulns(services)
        unique = index_unique_findings(vuln_map)
        unique = [
            finding for finding in unique
            if finding.get("classification") in {CONFIRMED, LIKELY, POSSIBLE}
        ]
        if self.vuln_check and self.vuln_source == "online" and any(f.get("cve") for f in unique):
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(None, enrich_with_epss_kev, unique)
        unique = [prioritize_finding(finding, exposure="unknown") for finding in unique]
        return vuln_map, unique, self._build_summary(unique)

    def module_classification(self, services: List[Dict]) -> Dict[str, List[str]]:
        modules = defaultdict(list)
        for svc in services:
            port = svc["port"]
            try:
                port = int(port)
            except (TypeError, ValueError):
                pass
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
        vuln_map, unique, summary = await self._correlate_all(services)
        modules = self.module_classification(services)
        return {
            "target": self.target,
            "os": self.os_info,
            "timestamp": datetime.now().isoformat(),
            "services": [f"{s['proto']}/{s['port']} {s['name']} {s['product']} {s['version']}".strip()
                         for s in services],
            "modules": modules,
            "vulnerabilities": vuln_map,
            "vulnerabilities_unique": unique,
            "summary": summary,
            "scan_status": {
                "complete": self._scan_complete,
                "notes": list(self._scan_notes),
                "services_discovered": len(services),
            },
            "raw_services": services,
        }

