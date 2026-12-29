# =============================================================================
#  Nemesis Scanner 4.2.1 - Copyright (c) 2026 Erfan Nahidi
#  Author: Erfan Nahidi | https://github.com/ErfanNahidi/Nemesis-Scanner
#  Personal project of Erfan Nahidi. All rights reserved.
#  Do not remove this notice. Redistribution without written permission
#  from the author is prohibited. See LICENSE for terms.
# =============================================================================
"""Website & Domain Intelligence engine for Nemesis Scanner.

A custom, dependency-free core that profiles a website/domain and audits its
security posture:

- DNS enumeration (A, AAAA, MX, TXT, NS, SOA, CAA) via raw DNS queries
- WHOIS lookup over raw TCP port 43 with response parsing
- HTTP header capture, technology fingerprinting, security header audit
- TLS certificate details and weakness detection
- Email security analysis (SPF / DMARC)
- Subdomain discovery via certificate transparency (crt.sh) and a compact
  DNS wordlist; DNS zone-transfer (AXFR) probing
- IP geolocation via the free ip-api.com endpoint (no key required)
- Information disclosure, cookie, HTTP method, and sensitive path checks
- WAF / CDN detection from header fingerprints

All network operations are read-only probes appropriate for authorized
assessments of targets you own or have written permission to test.
"""
import concurrent.futures
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import struct
import time
import urllib.error
import urllib.request
from urllib.parse import quote, urlparse
from datetime import datetime
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger("NemesisScanner")

USER_AGENT = "Mozilla/5.0 (compatible; NemesisScanner/4.1)"

# ---------------------------------------------------------------------------
# Low-level DNS client (UDP) — no external dependency
# ---------------------------------------------------------------------------
DNS_TYPES = {
    "A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15,
    "TXT": 16, "AAAA": 28, "SRV": 33, "CAA": 257,
}
TYPE_NAMES = {v: k for k, v in DNS_TYPES.items()}

DEFAULT_RESOLVERS = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]

# Compact subdomain wordlist (kept short so brute forcing stays fast and polite)
SUBDOMAIN_WORDLIST = [
    "www", "mail", "ftp", "admin", "portal", "vpn", "dev", "staging", "test",
    "api", "app", "apps", "blog", "shop", "store", "m", "mobile", "cdn",
    "media", "static", "assets", "img", "docs", "wiki", "git", "gitlab",
    "jenkins", "ci", "jira", "grafana", "kibana", "db", "sso", "login",
    "auth", "id", "support", "status", "monitor", "backup", "old", "beta",
    "demo", "exchange", "owa", "autodiscover", "remote", "citrix", "sip",
    "pbx", "webmail", "smtp", "imap", "pop", "ns1", "ns2", "dns", "vpn2",
    "waf", "proxy", "gateway", "cms", "crm", "erp", "intranet", "internal",
    "www2", "web", "mx", "autoconfig", "cpanel", "whm", "plesk", "webdisk",
]


def _build_dns_query(domain: str, record_type: str, transaction_id: int) -> bytes:
    """Encode a standard DNS query packet."""
    labels = [part for part in domain.strip(".").split(".") if part]
    question = b"".join(bytes([len(p)]) + p.encode() for p in labels) + b"\x00"
    header = struct.pack(">HHHHHH", transaction_id, 0x0100, 1, 0, 0, 0)
    return header + question + struct.pack(">HH", DNS_TYPES.get(record_type, 1), 1)


def _parse_dns_name(packet: bytes, offset: int) -> Tuple[str, int]:
    """Parse a (possibly compressed) DNS name; returns (name, next_offset).

    Malformed or truncated packets return an empty name and the packet length
    instead of raising IndexError.
    """
    labels = []
    jumped = False
    original_offset = offset
    guard = 0
    while guard < 64:
        guard += 1
        if offset >= len(packet):
            return "", len(packet)
        length = packet[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:  # compression pointer
            if offset + 2 > len(packet):
                return "", len(packet)
            pointer = struct.unpack(">H", packet[offset:offset + 2])[0] & 0x3FFF
            if pointer >= len(packet):
                return "", len(packet)
            if not jumped:
                original_offset = offset + 2
            offset = pointer
            jumped = True
            continue
        if length > 63 or offset + 1 + length > len(packet):
            return "", len(packet)
        labels.append(packet[offset + 1:offset + 1 + length].decode(errors="ignore"))
        offset += 1 + length
    return ".".join(labels), (original_offset if jumped else offset)


def parse_dns_response(packet: bytes) -> List[Dict[str, str]]:
    """Parse a DNS response into a list of records with name/type/data.

    Untrusted network data is bounds-checked at every step; a malformed or
    truncated response yields an empty list rather than an exception.
    """
    if len(packet) < 12:
        return []
    try:
        _, flags, questions, answers, _, _ = struct.unpack(">HHHHHH", packet[:12])
        if flags & 0xF != 0:  # rcode != NOERROR
            return []
        offset = 12
        for _ in range(min(int(questions), 100)):
            _, offset = _parse_dns_name(packet, offset)
            offset += 4
            if offset > len(packet):
                return []
        records = []
        for _ in range(min(int(answers), 1000)):
            if offset + 10 > len(packet):
                break
            name, offset = _parse_dns_name(packet, offset)
            if offset + 10 > len(packet):
                break
            record_type, _, ttl, data_length = struct.unpack(
                ">HHIH", packet[offset:offset + 10]
            )
            offset += 10
            data_start = offset
            if data_start + data_length > len(packet):
                break
            type_name = TYPE_NAMES.get(record_type, str(record_type))
            data = ""
            if record_type == DNS_TYPES["A"] and data_length == 4:
                data = socket.inet_ntoa(packet[offset:offset + 4])
            elif record_type == DNS_TYPES["AAAA"] and data_length == 16:
                data = socket.inet_ntop(socket.AF_INET6, packet[offset:offset + 16])
            elif record_type in (DNS_TYPES["NS"], DNS_TYPES["CNAME"], DNS_TYPES["PTR"]):
                data, _ = _parse_dns_name(packet, offset)
            elif record_type == DNS_TYPES["MX"] and data_length >= 3:
                preference = struct.unpack(">H", packet[offset:offset + 2])[0]
                exchange, _ = _parse_dns_name(packet, offset + 2)
                data = f"{preference} {exchange}"
            elif record_type == DNS_TYPES["SOA"] and data_length >= 22:
                primary, next_offset = _parse_dns_name(packet, offset)
                admin, next_offset = _parse_dns_name(packet, next_offset)
                if next_offset + 20 <= len(packet):
                    serial, refresh, retry, expire, minimum = struct.unpack(
                        ">IIIII", packet[next_offset:next_offset + 20]
                    )
                    data = f"{primary} {admin} {serial}"
            elif record_type == DNS_TYPES["TXT"]:
                parts = []
                cursor = offset
                end = offset + data_length
                while cursor < end and cursor < len(packet):
                    chunk_len = packet[cursor]
                    if cursor + 1 + chunk_len > len(packet):
                        break
                    parts.append(packet[cursor + 1:cursor + 1 + chunk_len].decode(errors="ignore"))
                    cursor += 1 + chunk_len
                data = "".join(parts)
            else:
                data = packet[offset:offset + data_length].hex()
            offset = data_start + data_length
            records.append({"name": name, "type": type_name, "ttl": str(ttl), "data": data})
        return records
    except (struct.error, IndexError, ValueError):
        return []


def query_dns(
    domain: str,
    record_type: str = "A",
    resolvers: Optional[List[str]] = None,
    timeout: float = 4.0,
) -> List[Dict[str, str]]:
    """Query one record type against the resolver list; returns parsed records."""
    for resolver in resolvers or DEFAULT_RESOLVERS:
        transaction_id = int(time.time() * 1000) & 0xFFFF
        query = _build_dns_query(domain, record_type, transaction_id)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(query, (resolver, 53))
                packet, _ = sock.recvfrom(4096)
            if len(packet) >= 12 and packet[:2] == query[:2]:
                return parse_dns_response(packet)
        except (socket.timeout, OSError):
            continue
    return []


def dns_enumerate(domain: str, record_types: Optional[List[str]] = None) -> Dict[str, List[str]]:
    """Collect the common record types for a domain.

    Record types are queried concurrently with a small bounded pool; the
    returned mapping preserves the requested record-type order.
    """
    types = record_types or ["A", "AAAA", "MX", "TXT", "NS", "SOA", "CAA"]
    results: Dict[str, List[str]] = {}

    def _query(record_type: str) -> Tuple[str, List[Dict[str, str]]]:
        return record_type, query_dns(domain, record_type)

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(7, len(types))) as pool:
        for record_type, records in pool.map(_query, types):
            values = []
            for record in records:
                value = record.get("data", "")
                if value and value not in values:
                    values.append(value)
            if values:
                results[record_type] = values
    return results


def whois_query(query: str, server: Optional[str] = None, timeout: float = 8.0) -> Optional[str]:
    """Run a WHOIS query over TCP port 43 and return the raw response."""
    target_server = server or WHOIS_SERVERS[""]
    # A WHOIS query is one line; strip CR/LF so user-controlled values cannot
    # inject additional protocol commands.
    query = " ".join(str(query or "").split())
    if not query:
        return None
    try:
        with socket.create_connection((target_server, 43), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(f"{query}\r\n".encode())
            chunks = []
            total = 0
            while total < 131072:
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
        return b"".join(chunks).decode(errors="ignore").strip() or None
    except (socket.timeout, OSError):
        return None


def _tld_of(domain: str) -> str:
    parts = domain.strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in (
        "co", "com", "org", "net", "gov", "ac", "edu", "or", "go",
    ):
        return ".".join(parts[-2:])
    return parts[-1] if parts else ""


def parse_whois(raw: str) -> Dict[str, str]:
    """Extract common WHOIS fields from a raw registry response."""
    result: Dict[str, str] = {}
    name_servers: List[str] = []
    statuses: List[str] = []
    for line in raw.splitlines():
        if ":" not in line or line.startswith(("%", "#")):
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if not value:
            continue
        if key.startswith("name server") or key == "nserver":
            if value.lower() not in [n.lower() for n in name_servers]:
                name_servers.append(value)
            continue
        if key == "status":
            if value not in statuses:
                statuses.append(value)
            continue
        if key in (
            "domain name", "registry domain id", "registrar", "registrar url",
            "registrar iana id", "updated date", "creation date",
            "registry expiry date", "registrant organization",
            "registrant country", "registrant state/province", "dnssec",
            "org", "netrange", "cidr", "inetnum", "descr", "country", "address",
        ) or key.startswith("expir"):
            result.setdefault(key, value)
    if name_servers:
        result["name_servers"] = ", ".join(name_servers)
    if statuses:
        result["status"] = ", ".join(statuses)
    return result


def whois_lookup(domain: str, timeout: float = 8.0) -> Dict[str, str]:
    """Structured WHOIS for a domain: follows the IANA referral to the registry."""
    raw = whois_query(domain, WHOIS_SERVERS[""], timeout)
    if not raw:
        return {"query": domain, "error": "WHOIS unreachable"}
    referral = None
    for line in raw.splitlines():
        if line.lower().startswith("whois:"):
            referral = line.split(":", 1)[1].strip()
            break
    registry_server = referral or WHOIS_SERVERS.get(_tld_of(domain))
    body = whois_query(domain, registry_server, timeout) or raw
    result = {"query": domain}
    result.update(parse_whois(body))
    return result


# ---------------------------------------------------------------------------
# HTTP helpers (urllib, no external dependency)
# ---------------------------------------------------------------------------
def _is_private_address(host: str) -> bool:
    """True for loopback/private/link-local addresses (SSRF guard)."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_private or address.is_loopback or address.is_link_local or address.is_reserved


class _RestrictedRedirects(urllib.request.HTTPRedirectHandler):
    """Follow only http(s) redirects, with a small hop limit.

    A redirect may not escalate from a public host to a private, loopback or
    link-local address (cloud metadata endpoints, internal services).
    """

    max_redirects = 5

    def __init__(self, initial_host: str = ""):
        super().__init__()
        self.initial_host = (initial_host or "").strip().lower()

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlparse(newurl)
        if parsed.scheme not in ("http", "https"):
            return None
        redirects = getattr(req, "nemesis_redirects", 0)
        if redirects >= self.max_redirects:
            return None
        new_host = (parsed.hostname or "").strip().lower()
        if _is_private_address(new_host) and not _is_private_address(self.initial_host):
            return None
        if parsed.username or parsed.password:
            return None
        req.nemesis_redirects = redirects + 1
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _validate_hostname(host: str) -> bool:
    """Validate a hostname/IP without allowing URL meta-characters."""
    if not host or len(host) > 253:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if any(ch in host for ch in "/?#@\\ \t\r\n:"):
        return False
    labels = host.split(".")
    if not labels or any(not label for label in labels):
        return False
    for label in labels:
        if len(label) > 63 or label.startswith("-") or label.endswith("-"):
            return False
        if not re.match(r"^[A-Za-z0-9_.-]+$", label):
            return False
    return True


def _validate_http_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    if parsed.username or parsed.password:
        return False
    return _validate_hostname(parsed.hostname or "")


def _tls_context(verify_tls: bool) -> ssl.SSLContext:
    if verify_tls:
        return ssl.create_default_context()
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def http_get(
    url: str,
    timeout: float = 10.0,
    max_bytes: int = 262144,
    method: str = "GET",
    verify_tls: bool = True,
) -> Tuple[Optional[int], Dict[str, str], bytes]:
    """Fetch an http(s) URL; never follows non-HTTP redirects.

    TLS verification is enabled by default. ``verify_tls=False`` is available
    for deliberate probing of self-signed/internal services and callers should
    record that decision. Non-HTTP schemes and embedded credentials are
    rejected before any network operation.
    """
    if not _validate_http_url(url):
        logger.warning("Refusing non-HTTP(s) or malformed URL: %s", url[:200])
        return None, {}, b""
    context = _tls_context(verify_tls)
    initial_host = (urlparse(url).hostname or "").lower()
    opener = urllib.request.build_opener(
        _RestrictedRedirects(initial_host),
        urllib.request.HTTPSHandler(context=context),
    )
    request = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT})
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, {k.lower(): v for k, v in response.headers.items()}, response.read(max_bytes)
    except urllib.error.HTTPError as error:
        body = error.read(max_bytes) if hasattr(error, "read") else b""
        return error.code, {k.lower(): v for k, v in error.headers.items()}, body
    except (urllib.error.URLError, socket.timeout, OSError, ValueError):
        return None, {}, b""


# ---------------------------------------------------------------------------
# Technology fingerprinting
# ---------------------------------------------------------------------------
TECH_SIGNATURES: List[Tuple[str, str, str, str]] = [
    # (category, name, hint, where) — where is "header" or "body"
    ("server", "Nginx", "server: nginx", "header"),
    ("server", "Apache httpd", "server: apache", "header"),
    ("server", "Microsoft IIS", "server: microsoft-iis", "header"),
    ("server", "LiteSpeed", "server: litespeed", "header"),
    ("server", "Caddy", "server: caddy", "header"),
    ("server", "OpenResty", "server: openresty", "header"),
    ("cms", "WordPress", "x-pingback", "header"),
    ("cms", "WordPress", "/wp-content/", "body"),
    ("cms", "Drupal", "/sites/default/files", "body"),
    ("cms", "Joomla", "/media/jui", "body"),
    ("cms", "Magento", "mage/cookies", "body"),
    ("cms", "Shopify", "cdn.shopify.com", "body"),
    ("cms", "Squarespace", "squarespace.com", "body"),
    ("cms", "Wix", "wix.com", "body"),
    ("framework", "Rails", "csrf-token", "body"),
    ("framework", "Django", "csrfmiddlewaretoken", "body"),
    ("framework", "Laravel", "laravel_session", "header"),
    ("framework", "ASP.NET", "x-aspnet-version", "header"),
    ("framework", "Express", "x-powered-by: express", "header"),
    ("framework", "PHP", "x-powered-by: php", "header"),
    ("framework", "Next.js", "__next/data", "body"),
    ("framework", "Spring Boot", "x-application-context", "header"),
    ("analytics", "Google Analytics", "googletagmanager.com", "body"),
    ("analytics", "Matomo", "matomo", "body"),
    ("cdn", "Cloudflare", "cf-ray", "header"),
    ("cdn", "AWS CloudFront", "x-amz-cf-id", "header"),
    ("cdn", "Akamai", "x-akamai-transformed", "header"),
    ("cdn", "Fastly", "x-served-by", "header"),
    ("waf", "Cloudflare", "cf-ray", "header"),
    ("waf", "AWS WAF", "x-amzn-waf-action", "header"),
    ("waf", "Sucuri", "x-sucuri", "header"),
    ("waf", "Imperva", "x-iinfo", "header"),
    ("waf", "F5 BIG-IP", "x-cnection", "header"),
    ("waf", "ModSecurity", "mod_security", "header"),
]


def fingerprint_technologies(headers: Dict[str, str], body: bytes) -> List[Dict[str, str]]:
    """Detect servers, CMS, frameworks, analytics, CDN, and WAF from response data."""
    header_blob = "\\n".join(f"{k}: {v}" for k, v in headers.items()).lower()
    body_text = body[:65536].decode(errors="ignore").lower()
    detected: List[Dict[str, str]] = []
    seen = set()
    for category, name, hint, where in TECH_SIGNATURES:
        key = (category, name)
        if key in seen:
            continue
        haystack = header_blob if where == "header" else body_text
        if hint in haystack:
            seen.add(key)
            detected.append({"category": category, "name": name})
    return detected


# ---------------------------------------------------------------------------
# Email security analysis (SPF / DMARC)
# ---------------------------------------------------------------------------
def analyze_spf(txt_records: List[str]) -> Dict[str, object]:
    """Evaluate SPF record presence and safety issues."""
    spf_records = [r for r in txt_records if r.lower().startswith("v=spf1")]
    result: Dict[str, object] = {"record": None, "issues": []}
    if not spf_records:
        result["issues"].append("No SPF record published (domain is spoofable)")
        return result
    spf = spf_records[0]
    result["record"] = spf
    if len(spf_records) > 1:
        result["issues"].append("Multiple SPF records (RFC 7208 permits exactly one)")
    lowered = spf.lower()
    if "+all" in lowered or "?all" in lowered:
        result["issues"].append("SPF ends with a permissive qualifier (+all / ?all)")
    if not lowered.rstrip().endswith(("-all", "~all", "?all", "+all")):
        result["issues"].append("SPF record has no 'all' terminal mechanism")
    if "ptr:" in lowered or "ptr " in lowered:
        result["issues"].append("SPF uses the deprecated 'ptr' mechanism")
    if lowered.count("include:") > 10:
        result["issues"].append("SPF uses more than 10 include: mechanisms (DNS lookup limit)")
    result["policy"] = "strict (-all)" if lowered.rstrip().endswith("-all") else (
        "soft (~all)" if lowered.rstrip().endswith("~all") else "permissive"
    )
    return result


def analyze_dmarc(domain: str) -> Dict[str, object]:
    """Fetch and evaluate the DMARC record from _dmarc.<domain>."""
    result: Dict[str, object] = {"record": None, "issues": []}
    records = query_dns(f"_dmarc.{domain}", "TXT")
    dmarc_records = [r["data"] for r in records if r["data"].lower().startswith("v=dmarc1")]
    if not dmarc_records:
        result["issues"].append("No DMARC record published (no policy against spoofing)")
        return result
    dmarc = dmarc_records[0]
    result["record"] = dmarc
    policy = ""
    for tag in dmarc.split(";"):
        key, _, value = tag.strip().partition("=")
        key = key.strip().lower()
        value = value.strip()
        if key == "p":
            policy = value.lower()
        if key == "sp" and value.lower() == "none":
            result["issues"].append("DMARC sp=none leaves subdomains unprotected")
        if key == "pct" and value not in ("100", ""):
            result["issues"].append(f"DMARC pct={value} applies policy to a fraction of mail")
    if policy == "reject":
        result["policy_strength"] = "reject (strongest)"
    elif policy == "quarantine":
        result["policy_strength"] = "quarantine (good)"
    else:
        result["issues"].append("DMARC p=none is monitor-only (no enforcement)")
        result["policy_strength"] = "none (weakest)"
    rua = re.search(r"rua=([^;]+)", dmarc)
    result["rua"] = rua.group(1).strip() if rua else ""
    if not result["rua"]:
        result["issues"].append("DMARC has no aggregate reporting address (rua)")
    return result


# ---------------------------------------------------------------------------
# Subdomain discovery and zone transfer probing
# ---------------------------------------------------------------------------
def discover_subdomains_ct(domain: str, timeout: float = 15.0) -> List[str]:
    """Query certificate transparency logs via crt.sh for subdomain names."""
    if not _validate_hostname(domain):
        logger.warning("Refusing CT query for invalid domain: %r", domain[:200])
        return []
    url = f"https://crt.sh/?q=%25.{quote(domain, safe='')}&output=json"
    status, _, body = http_get(url, timeout=timeout, max_bytes=1048576)
    if status != 200 or not body:
        return []
    try:
        entries = json.loads(body.decode(errors="ignore"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return []
    names = set()
    for entry in entries if isinstance(entries, list) else []:
        name_value = str(entry.get("name_value", ""))
        for name in name_value.splitlines():
            name = name.strip().lower().lstrip("*.")
            if name.endswith(f".{domain.lower()}") or name == domain.lower():
                names.add(name)
    return sorted(names)


def discover_subdomains_dns(
    domain: str,
    wordlist: Optional[List[str]] = None,
    max_workers: int = 20,
    timeout: float = 3.0,
) -> List[str]:
    """Resolve common subdomain prefixes against public resolvers."""
    prefixes = wordlist if wordlist is not None else SUBDOMAIN_WORDLIST
    candidates = [f"{prefix}.{domain}" for prefix in prefixes]
    found = []

    def _resolve(candidate: str) -> Optional[str]:
        records = query_dns(candidate, "A", timeout=timeout)
        if any(r["type"] in ("A", "CNAME") for r in records):
            return candidate
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        for result in pool.map(_resolve, candidates):
            if result:
                found.append(result)
    return sorted(found)


def _recv_dns_tcp(sock: socket.socket, timeout: float) -> bytes:
    """Read one length-prefixed TCP DNS message; returns b"" on error."""
    sock.settimeout(timeout)
    header = b""
    while len(header) < 2:
        chunk = sock.recv(2 - len(header))
        if not chunk:
            return b""
        header += chunk
    length = struct.unpack(">H", header)[0]
    if length == 0:
        return b""
    data = b""
    while len(data) < length:
        chunk = sock.recv(min(65535, length - len(data)))
        if not chunk:
            break
        data += chunk
    return data


def check_zone_transfer(domain: str, nameservers: Optional[List[str]] = None, timeout: float = 6.0) -> Dict[str, object]:
    """Attempt an AXFR against each nameserver; a success is a HIGH finding.

    Only a response that actually contains answer records is treated as a
    successful transfer; a short error reply is not a zone dump.
    """
    if not _validate_hostname(domain):
        return {"servers_checked": [], "vulnerable": [], "records": {}}
    servers = nameservers or dns_enumerate(domain, ["NS"]).get("NS", [])
    result: Dict[str, object] = {"servers_checked": [], "vulnerable": [], "records": {}}
    for server in servers:
        hostname = server.split()[-1] if " " in server else server
        if not _validate_hostname(hostname):
            continue
        try:
            address = socket.gethostbyname(hostname)
        except socket.gaierror:
            continue
        result["servers_checked"].append(hostname)
        transaction_id = int(time.time() * 1000) & 0xFFFF
        query = _build_axfr_query(domain, transaction_id)
        try:
            with socket.create_connection((address, 53), timeout=timeout) as sock:
                # TCP DNS: 2-byte length prefix
                sock.sendall(struct.pack(">H", len(query)) + query)
                data = _recv_dns_tcp(sock, timeout)
                if not data or len(data) < 12 or data[:2] != query[:2]:
                    continue
                # A refused/failed AXFR is a small error message, not a zone.
                flags = struct.unpack(">H", data[2:4])[0]
                answers = struct.unpack(">H", data[6:8])[0]
                if flags & 0xF == 0 and (answers > 0 or len(data) > 512):
                    result["vulnerable"].append(hostname)
                    result["records"][hostname] = f"zone transfer responded with {answers} record(s)"
        except (socket.timeout, OSError):
            continue
    return result


def _build_axfr_query(domain: str, transaction_id: int) -> bytes:
    """Build a DNS query with the AXFR opcode (type 252)."""
    labels = [part for part in domain.strip(".").split(".") if part]
    question = b"".join(bytes([len(p)]) + p.encode() for p in labels) + b"\x00"
    header = struct.pack(">HHHHHH", transaction_id, 0x0000, 1, 0, 0, 0)
    return header + question + struct.pack(">HH", 252, 1)


# ---------------------------------------------------------------------------
# IP geolocation (free ip-api.com, no key required)
# ---------------------------------------------------------------------------
def ip_geolocation(ip_address_value: str, timeout: float = 8.0) -> Dict[str, str]:
    """Geolocate an IP with the free ip-api.com endpoint."""
    try:
        ip_address_value = str(ipaddress.ip_address(ip_address_value))
    except ValueError:
        logger.warning("Refusing geolocation for non-IP value: %r", ip_address_value[:200])
        return {}
    url = f"http://ip-api.com/json/{ip_address_value}?fields=status,country,regionName,city,isp,org,as,reverse,hosting,proxy"
    status, _, body = http_get(url, timeout=timeout)
    if status != 200 or not body:
        return {}
    try:
        payload = json.loads(body.decode(errors="ignore"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return {}
    if payload.get("status") != "success":
        return {}
    return {k: str(v) for k, v in payload.items() if k != "status"}


# ---------------------------------------------------------------------------
# TLS certificate details
# ---------------------------------------------------------------------------
def tls_certificate_info(host: str, port: int = 443, timeout: float = 6.0) -> Dict[str, object]:
    """Collect certificate subject/issuer/SAN/expiry from a TLS service."""
    result: Dict[str, object] = {"issues": []}
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
                protocol = tls_sock.version()
                cipher = tls_sock.cipher()
    except ssl.SSLCertVerificationError as error:
        result["issues"].append(f"Untrusted certificate: {error.verify_message}")
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                    cert = tls_sock.getpeercert()
                    protocol = tls_sock.version()
                    cipher = tls_sock.cipher()
        except Exception:
            return result
    except Exception:
        return result
    if not cert:
        return result
    subject = dict(x[0] for x in cert.get("subject", ()))
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    result["subject_cn"] = subject.get("commonName", "")
    result["issuer_cn"] = issuer.get("commonName", "")
    result["issuer_org"] = issuer.get("organizationName", "")
    san = []
    for entry in cert.get("subjectAltName", ()):
        if entry[0] == "DNS":
            san.append(entry[1])
    result["san"] = san[:20]
    result["not_before"] = cert.get("notBefore", "")
    result["not_after"] = cert.get("notAfter", "")
    result["protocol"] = protocol or ""
    result["cipher"] = cipher[0] if cipher else ""
    result["expired"] = _cert_expired_web(cert.get("notAfter", ""))
    result["self_signed"] = subject.get("commonName") == issuer.get("commonName")
    if result["expired"]:
        result["issues"].append("Certificate has expired")
    if result["self_signed"]:
        result["issues"].append("Certificate is self-signed")
    try:
        expiry = datetime.strptime(cert.get("notAfter", ""), "%b %d %H:%M:%S %Y %Z")
        days_left = (expiry - datetime.now()).days
        result["days_left"] = days_left
        if 0 <= days_left <= 14:
            result["issues"].append(f"Certificate expires in {days_left} day(s)")
    except (ValueError, TypeError):
        pass
    if protocol and protocol in ("TLSv1", "TLSv1.1"):
        result["issues"].append(f"Obsolete protocol negotiated: {protocol}")
    return result


def _cert_expired_web(not_after: str) -> bool:
    try:
        return datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z") < datetime.now()
    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------------------
# Website security audit
# ---------------------------------------------------------------------------
SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS", "high"),
    ("content-security-policy", "Content-Security-Policy", "high"),
    ("x-content-type-options", "X-Content-Type-Options", "medium"),
    ("x-frame-options", "X-Frame-Options", "medium"),
    ("referrer-policy", "Referrer-Policy", "low"),
    ("permissions-policy", "Permissions-Policy", "low"),
    ("x-xss-protection", "X-XSS-Protection", "info"),
    ("cross-origin-opener-policy", "Cross-Origin-Opener-Policy", "low"),
    ("cross-origin-resource-policy", "Cross-Origin-Resource-Policy", "low"),
]

INFORMATION_DISCLOSURE_HEADERS = [
    ("server", "Server version/header disclosed"),
    ("x-powered-by", "Technology disclosed via X-Powered-By"),
    ("x-aspnet-version", "ASP.NET version disclosed"),
    ("x-aspnetmvc-version", "ASP.NET MVC version disclosed"),
    ("x-generator", "CMS disclosed via X-Generator"),
]


def audit_security_headers(headers: Dict[str, str]) -> Tuple[List[Dict], List[Dict]]:
    """Return (missing_headers, disclosed_headers) findings."""
    missing = []
    disclosed = []
    for header_name, display, severity in SECURITY_HEADERS:
        if header_name not in headers:
            missing.append({
                "check": f"Missing {display} header",
                "severity": severity.upper(),
                "detail": f"The {header_name} response header is absent.",
            })
    for header_name, description in INFORMATION_DISCLOSURE_HEADERS:
        if header_name in headers:
            value = headers[header_name]
            disclosed.append({
                "check": description,
                "severity": "LOW",
                "detail": f"{header_name}: {value}",
            })
    return missing, disclosed


def audit_cookies_web(headers: Dict[str, str], is_https: bool) -> List[Dict]:
    """Evaluate Set-Cookie flags from the captured headers."""
    findings = []
    cookie_header = headers.get("set-cookie", "")
    if not cookie_header:
        return findings
    cookies = [c.strip() for c in cookie_header.split(",") if "=" in c and ";" not in c.split("=")[0]]
    # urllib collapses multiple Set-Cookie into one comma-joined value in some versions
    for cookie in cookies:
        name = cookie.split("=", 1)[0].strip()
        lowered = cookie.lower()
        if "httponly" in lowered and "secure" in lowered:
            continue
        if "httponly" not in lowered:
            findings.append({
                "check": f"Cookie '{name}' missing HttpOnly",
                "severity": "LOW",
                "detail": "JavaScript can read this cookie (XSS impact increases).",
            })
        if is_https and "secure" not in lowered:
            findings.append({
                "check": f"Cookie '{name}' missing Secure over HTTPS",
                "severity": "MEDIUM",
                "detail": "Cookie may be sent over unencrypted connections.",
            })
    return findings


def audit_http_methods(url: str, headers: Dict[str, str]) -> List[Dict]:
    """Detect enabled dangerous HTTP methods."""
    findings = []
    allow = headers.get("allow", "")
    if not allow:
        status, probe_headers, _ = http_get(url, timeout=6.0, method="OPTIONS")
        if status is not None:
            allow = probe_headers.get("allow", "")
    if allow:
        allowed = {m.strip().upper() for m in allow.split(",")}
        for method, severity in (("PUT", "HIGH"), ("DELETE", "HIGH"), ("TRACE", "MEDIUM")):
            if method in allowed:
                findings.append({
                    "check": f"HTTP {method} method enabled",
                    "severity": severity,
                    "detail": f"Allow header lists {method} on the target.",
                })
    return findings


WEB_SENSITIVE_PATHS = [
    ("/.git/config", "Exposed Git repository", "[core]"),
    ("/.env", "Exposed environment file", "="),
    ("/.DS_Store", "macOS metadata file", ""),
    ("/server-status", "Apache server-status", "server status"),
    ("/server-info", "Apache server-info", "server information"),
    ("/phpinfo.php", "PHP configuration disclosure", "php version"),
    ("/info.php", "PHP configuration disclosure", "php version"),
    ("/actuator", "Spring Boot actuator", "_links"),
    ("/actuator/env", "Spring Boot environment", "property"),
    ("/actuator/heapdump", "Spring Boot heap dump", ""),
    ("/manager/html", "Tomcat manager", "tomcat"),
    ("/wp-json/wp/v2/users", "WordPress user enumeration", '"id"'),
    ("/xmlrpc.php", "WordPress XML-RPC enabled", "xmlrpc"),
    ("/wp-login.php", "WordPress login exposed", "wp-login"),
    ("/.htaccess", "Apache .htaccess exposed", ""),
    ("/.htpasswd", "Apache .htpasswd exposed", ""),
    ("/web.config", "ASP.NET configuration exposed", ""),
    ("/backup.zip", "Backup archive exposed", ""),
    ("/backup.sql", "Database dump exposed", ""),
    ("/db.sql", "Database dump exposed", ""),
    ("/dump.sql", "Database dump exposed", ""),
    ("/debug/default/view", "Django debug view", ""),
    ("/console", "Administration console", ""),
    ("/admin/config", "Admin configuration page", ""),
    ("/swagger-ui.html", "Swagger API documentation", "swagger"),
    ("/v2/api-docs", "API specification exposed", ""),
    ("/openapi.json", "OpenAPI specification exposed", "openapi"),
    ("/elasticsearch", "Elasticsearch exposed", "cluster_name"),
    ("/solr/admin", "Solr admin exposed", "solr"),
    ("/jenkins", "Jenkins exposed", "jenkins"),
    ("/cgi-bin/", "CGI directory listing", "index of"),
    ("/robots.txt", None, None),  # fetched for analysis, never a finding
    ("/sitemap.xml", None, None),
]


def audit_sensitive_paths(base_url: str, timeout: float = 6.0) -> Tuple[List[Dict], Dict[str, str]]:
    """Probe well-known sensitive paths; also harvest robots.txt/sitemap.xml.

    Probes run concurrently with a bounded pool so one slow path cannot
    dominate the audit. Results preserve the configured order.
    """
    def probe(item):
        path, description, marker = item
        url = base_url.rstrip("/") + path
        status, _, body = http_get(url, timeout=timeout, max_bytes=131072)
        return path, description, marker, status, body

    findings = []
    harvested = {}
    workers = min(8, len(WEB_SENSITIVE_PATHS))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for path, description, marker, status, body in pool.map(probe, WEB_SENSITIVE_PATHS):
            if status is None:
                continue
            if path == "/robots.txt" and status == 200:
                harvested["robots.txt"] = body[:4096].decode(errors="ignore")
                continue
            if path == "/sitemap.xml" and status == 200:
                harvested["sitemap.xml"] = f"{len(body)} bytes"
                continue
            if description is None or status != 200:
                continue
            text = body[:4096].decode(errors="ignore").lower()
            if marker and marker not in text:
                continue
            findings.append({
                "check": description,
                "severity": "HIGH",
                "detail": f"{path} returned HTTP 200" + (f" and contains '{marker}'" if marker else ""),
            })
    return findings, harvested


def _normalize_target(target: str) -> Tuple[str, str, str, bool]:
    """Split user input into (domain, base_url, host_header, is_ip).

    Accepts "example.com", "https://example.com/path", "1.2.3.4".
    Rejects non-HTTP(S) schemes, embedded credentials, whitespace and invalid
    hosts before any request is made.
    """
    value = target.strip().rstrip("/")
    if not value:
        raise ValueError("target is required")
    if any(ch in value for ch in "\r\n\t "):
        raise ValueError("target contains whitespace")
    is_ip = False
    try:
        ipaddress.ip_address(value)
        is_ip = True
    except ValueError:
        pass
    if is_ip:
        # IPv6 literals must be bracketed inside a URL authority.
        url_host = f"[{value}]" if ":" in value else value
        return value, f"https://{url_host}", value, True
    if "://" in value:
        scheme, rest = value.split("://", 1)
        if scheme.lower() not in ("http", "https"):
            raise ValueError("Only http and https targets are supported")
        authority = rest.split("/", 1)[0]
        if "@" in authority:
            raise ValueError("Credentials in URLs are not allowed")
        host = authority
        if not _validate_hostname(host):
            raise ValueError("Invalid target host")
        return host, f"{scheme.lower()}://{host}", host, False
    if not _validate_hostname(value):
        raise ValueError("Invalid hostname or IP address")
    return value, f"https://{value}", value, False


def _domain_of(host: str) -> str:
    """Best-effort registrable domain from a hostname (www.example.com -> example.com)."""
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "gov", "ac", "edu"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def profile_website(
    target: str,
    level: str = "standard",
    include_subdomains: bool = None,
    timeout: float = 8.0,
    insecure_tls: bool = False,
) -> Dict:
    """Run the full website intelligence and security profile.

    Levels:
      passive  — DNS, WHOIS, headers via one request, TLS certificate
      standard — passive + tech fingerprint, security audit, email security, geo
      deep     — standard + subdomain discovery (CT + DNS), zone transfer probe

    TLS verification is on by default. Set ``insecure_tls`` (or
    NEMESIS_INSECURE_TLS=1) only to probe self-signed/internal services; a
    fallback to plaintext is then recorded explicitly.
    """
    level = (level or "standard").lower()
    if level not in ("passive", "standard", "deep"):
        raise ValueError("level must be passive, standard, or deep")
    insecure_tls = bool(insecure_tls) or os.environ.get("NEMESIS_INSECURE_TLS", "").strip().lower() in ("1", "true", "yes")
    verify_tls = not insecure_tls

    domain, base_url, host, is_ip = _normalize_target(target)
    started = time.monotonic()
    profile: Dict[str, object] = {
        "target": target,
        "domain": domain,
        "base_url": base_url,
        "is_ip": is_ip,
        "level": level,
        "timestamp": datetime.now().isoformat(),
        "findings": [],
    }

    def add_finding(check: str, severity: str, detail: str = "", category: str = "web"):
        profile["findings"].append({
            "category": category,
            "check": check,
            "severity": severity.upper(),
            "detail": detail,
        })

    # ---- DNS ------------------------------------------------------------
    if not is_ip:
        profile["dns"] = dns_enumerate(domain)
        a_records = profile["dns"].get("A", [])
    else:
        profile["dns"] = {"A": [host]}
        a_records = [host]

    # ---- HTTP headers + body ---------------------------------------------
    status, headers, body = http_get(base_url, timeout=timeout, verify_tls=verify_tls)
    tls_fallback = False
    if status is None and base_url.startswith("https://") and verify_tls:
        add_finding(
            "TLS certificate verification failed",
            "MEDIUM",
            "The HTTPS connection could not be verified; falling back to plaintext HTTP for the remaining checks.",
            "tls",
        )
    if status is None:
        # retry over plain http when https fails (recorded as an explicit fallback)
        status, headers, body = http_get(f"http://{host}", timeout=timeout, verify_tls=False)
        if status is not None:
            profile["base_url"] = f"http://{host}"
            base_url = profile["base_url"]
            tls_fallback = True
    profile["tls_verification"] = (
        "disabled" if insecure_tls else "fallback" if tls_fallback
        else "verified" if base_url.startswith("https://") else "none"
    )
    profile["http"] = {
        "status": status,
        "headers": headers,
        "body_bytes": len(body),
    }
    is_https = base_url.startswith("https://")

    # ---- WHOIS ------------------------------------------------------------
    if not is_ip:
        profile["whois"] = whois_lookup(domain, timeout=min(timeout, 8.0))
        expiry_raw = profile["whois"].get("registry expiry date") or profile["whois"].get("expir date")
        if expiry_raw:
            add_finding("Domain expiry", "INFO", expiry_raw, "whois")

    # ---- IP geolocation ----------------------------------------------------
    if a_records:
        geo = ip_geolocation(a_records[0], timeout=min(timeout, 6.0))
        if geo:
            profile["geolocation"] = geo

    # ---- TLS ---------------------------------------------------------------
    if is_https:
        tls = tls_certificate_info(host, 443, timeout=min(timeout, 6.0))
        profile["tls"] = tls
        for issue in tls.get("issues", []):
            severity = "HIGH" if ("expired" in issue.lower() or "obsolete" in issue.lower()) else "MEDIUM"
            add_finding(issue, severity, tls.get("subject_cn", ""), "tls")

    # ---- Technology fingerprint --------------------------------------------
    techs = fingerprint_technologies(headers, body)
    profile["technologies"] = techs
    wafs = [t["name"] for t in techs if t["category"] == "waf"]
    profile["waf_detected"] = wafs

    if level in ("standard", "deep"):
        # ---- Security headers ---------------------------------------------
        missing, disclosed = audit_security_headers(headers)
        for item in missing:
            add_finding(item["check"], item["severity"], item["detail"], "headers")
        for item in disclosed:
            add_finding(item["check"], item["severity"], item["detail"], "headers")

        # ---- Cookies -------------------------------------------------------
        for item in audit_cookies_web(headers, is_https):
            add_finding(item["check"], item["severity"], item["detail"], "cookies")

        # ---- HTTP methods --------------------------------------------------
        for item in audit_http_methods(base_url, headers):
            add_finding(item["check"], item["severity"], item["detail"], "methods")

        # ---- Sensitive paths + robots/sitemap ------------------------------
        path_findings, harvested = audit_sensitive_paths(base_url, timeout=min(timeout, 6.0))
        for item in path_findings:
            add_finding(item["check"], item["severity"], item["detail"], "exposure")
        if harvested:
            profile["harvested"] = harvested

        # ---- Email security (SPF / DMARC) ----------------------------------
        if not is_ip:
            txt_records = profile["dns"].get("TXT", [])
            spf = analyze_spf(txt_records)
            dmarc = analyze_dmarc(_domain_of(domain))
            profile["email_security"] = {"spf": spf, "dmarc": dmarc}
            for issue in spf["issues"]:
                add_finding("SPF: " + issue, "MEDIUM", spf.get("record") or "", "email")
            for issue in dmarc["issues"]:
                add_finding("DMARC: " + issue, "MEDIUM", dmarc.get("record") or "", "email")

    if level == "deep" and not is_ip:
        # ---- Subdomain discovery -------------------------------------------
        ct_names = discover_subdomains_ct(domain)
        dns_names = discover_subdomains_dns(domain)
        all_names = sorted(set(ct_names) | set(dns_names))
        profile["subdomains"] = {
            "count": len(all_names),
            "certificate_transparency": ct_names,
            "dns_bruteforce": dns_names,
            "all": all_names[:200],
        }
        # ---- Zone transfer --------------------------------------------------
        axfr = check_zone_transfer(domain)
        profile["zone_transfer"] = axfr
        for server in axfr["vulnerable"]:
            add_finding(
                "DNS zone transfer (AXFR) allowed",
                "HIGH",
                f"{server} answered an AXFR request for {domain}",
                "dns",
            )

    profile["elapsed_seconds"] = round(time.monotonic() - started, 2)
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    profile["findings"].sort(key=lambda f: severity_order.get(f["severity"], 5))
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for finding in profile["findings"]:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
    profile["severity_counts"] = counts
    return profile
