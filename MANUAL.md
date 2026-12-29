# Nemesis Scanner — Full Manual / راهنمای تخصصی

**Version 4.2.1** · Author: Erfan Nahidi · © 2026 — all rights reserved

This is the technical reference. For a quick introduction see [README](README.md) (English) or [README_FA.md](فارسی).

---

## Table of Contents

1. [Requirements & Installation](#1-requirements--installation)
2. [Command Line Reference](#2-command-line-reference)
3. [Scan Modes & Technical Behavior](#3-scan-modes--technical-behavior)
4. [Vulnerability Engine (CPE / EPSS / KEV)](#4-vulnerability-engine)
5. [Website & Domain Intelligence](#5-website--domain-intelligence)
6. [Deep Inspection Probes](#6-deep-inspection-probes)
7. [Scan Diff & Attack Chains](#7-scan-diff--attack-chains)
8. [Scheduled Scans](#8-scheduled-scans)
9. [Configuration & API Keys](#9-configuration--api-keys)
10. [Reports & Output Formats](#10-reports--output-formats)
11. [Interactive Menu Map](#11-interactive-menu-map)
12. [Data Storage & Files](#12-data-storage--files)
13. [Legal & Authorized Use](#13-legal--authorized-use)

---

## 1. Requirements & Installation

**System requirements**

| Component | Requirement |
|---|---|
| Python | 3.10+ (tested on 3.15) |
| Nmap | system package, on PATH |
| OS | Linux, Windows, macOS |
| Rights | root/admin optional — scans automatically degrade safely |

**Python dependencies** (`requirements.txt`): `python-nmap`, `colorama` (optional on Linux), `requests`, `jinja2` (optional, HTML reports).

**Install methods**

```bash
# Debian/Ubuntu
sudo apt install ./dist/nemesis-scanner-cli_4.2.0_amd64.deb

# Fedora/RHEL
sudo dnf install ./dist/nemesis-scanner-cli-4.2.0-1.x86_64.rpm

# Arch
sudo pacman -U ./dist/nemesis-scanner-cli-4.2.0-1-x86_64.pkg.tar.zst

# AppImage (any distro)
chmod +x dist/NemesisScanner-CLI-4.2.0-x86_64.AppImage && ./dist/NemesisScanner-CLI-4.2.0-x86_64.AppImage

# From source
git clone https://github.com/ErfanNahidi/Nemesis-Scanner.git
cd Nemesis-Scanner/CLI
python3 -m pip install -r requirements.txt
python3 cli.py
```

**Build packages locally**

```bash
./build-linux.sh           # AppImage + DEB + RPM + Pacman on Linux
pwsh build-windows.ps1     # Windows exe via PyInstaller
```

**Verify installation**

```bash
python3 cli.py --help
nmap --version
python3 -m unittest discover -s tests   # 54 tests
```

---

## 2. Command Line Reference

```
cli.py [targets...] [options]
```

### Core options

| Option | Description |
|---|---|
| `targets` | one or more IPs, hostnames, or CIDR ranges |
| `-m, --mode MODE` | `quick` (default), `common`, `full`, `turbo`, `custom` |
| `-t, --threads N` | concurrent targets (default 10) |
| `--vuln-check` | enable vulnerability correlation |
| `--vuln-source` | `offline` (default) or `online` (NVD live queries) |
| `--stealth` | slow timing (`-T2`), fragmentation-friendly |
| `--aggressive` | fast timing (`-T5`, min-rate 2000) |
| `--turbo` | 15 critical ports, insane timing |
| `--fragment` | Nmap `-f` (needs root) |
| `--source-port N` | Nmap `--source-port` |
| `--spoof-mac MAC` | Nmap `--spoof-mac` (needs root) |
| `--decoys LIST` | Nmap `-D` (needs root) |
| `--ttl N` | Nmap `--ttl` |
| `--nmap-args STR` | raw extra arguments appended to the Nmap command |
| `--skip-ping` | do not add `-Pn` |
| `--ipv6` | scan over IPv6 |

### Output options

| Option | Description |
|---|---|
| `-o, --output BASE` | write `BASE.json` / `.csv` / `.html` |
| `--format FMT` | `json` (default), `csv`, `html`, `all` |
| `--auto-save` | save to `reports/<target>_<timestamp>.<fmt>` |
| `--verbose` | show data sources, HTTP details, logs |

### Special modes

| Option | Description |
|---|---|
| `--diff OLD NEW` | compare two saved reports and exit |
| `--run-schedules` | execute due scheduled scans (for cron) and exit |
| `--config FILE` | JSON config; fills options not passed explicitly |
| `--email ADDR` | send report by email (needs `smtp` block in config) |
| `--slack URL` | send report to a Slack webhook |
| `--interactive` | force the interactive menu |

Unknown options cause an immediate parser error (they are never silently ignored).

### Examples

```bash
# Quick scan with local CVE matching, JSON report
python3 cli.py 192.168.1.20 -m quick --vuln-check --auto-save --format json

# Full scan, all ports, live NVD data, every output format
python3 cli.py 10.0.0.5 -m full --vuln-check --vuln-source online -o audit_10.0.0.5 --format all

# Scan a /24 range with 20 workers
python3 cli.py 192.168.1.0/24 -m turbo -t 20

# Compare two saved reports
python3 cli.py --diff reports/host_20260101.json reports/host_20260201.json

# Run due scheduled scans from cron
python3 cli.py --run-schedules
```

---

## 3. Scan Modes & Technical Behavior

| Mode | Ports | Timing | Notes |
|---|---|---|---|
| `quick` | ~38 TCP + common UDP | `-T5`, host-timeout 45s | default; with `--vuln-check` uses `--version-intensity 3` |
| `common` | top 1,000 TCP | `-T4` | heavier version detection (intensity 5) |
| `full` | all 65,535 TCP | `-T4`, host-timeout 8m | longest; combined with vuln scripts |
| `turbo` | 15 critical ports | `-T5`, min-rate 10000, max-rtt 100ms | `-n` (no DNS), tight timeouts |
| `custom` | user-defined | — | use `--nmap-args` freely |

**Privilege-aware behavior:** the scanner detects root/admin at runtime. `-O` (OS detection), `-sS` (SYN), `-f`, `--spoof-mac`, and `-D` are only added when privileges allow; otherwise it automatically falls back to `-sT` and skips OS detection. Scans never fail just because you are not root.

**False-empty fallback:** if a script-heavy scan reports a host up but zero TCP services, the scanner automatically retries with a safe plain TCP scan (`-sT -p 1-1000`) before concluding the host is closed.

**CIDR handling:** range targets are aggregated; results are keyed per-host. IPv6 targets get `-6` and their `ipv6` address entries are read correctly.

---

## 4. Vulnerability Engine

### 4.1 Local signatures

`core/static_vulns.json` — version-based signatures matched offline. No network needed.

### 4.2 CPE-exact NVD matching (online mode)

Plain keyword search against NVD produces many false positives. Nemesis instead:

1. Maps each discovered product to its official CPE (`core/vulnerability/cpe.py`, 150+ product mappings, e.g. `Apache httpd` → `cpe:2.3:a:apache:http_server`)
2. Queries NVD with `virtualMatchString` for that CPE + version
3. **Post-filters** results by the CVE's affected version ranges (`versionStartIncluding` / `versionEndExcluding`), so only CVEs that truly affect the discovered version survive
4. Falls back to keyword search only for products without a CPE mapping

### 4.3 EPSS + KEV enrichment

For every CVE with an ID, the engine fetches (batched, cached):

- **EPSS** from FIRST — probability of exploitation within 30 days, shown as a percentile badge
- **KEV** from CISA's Known Exploited Vulnerabilities catalog — boolean flag, cached 24h

Reports show `[KEV]` and `[EPSS 94.2%]` badges so prioritization reflects real attacker behavior, not just CVSS.

### 4.4 Vulners exploit enrichment (optional)

With a Vulners API key configured, each CVE additionally receives up to 5 exploit references (title + URL).

### 4.5 Caching

All NVD responses are cached in `~/.local/share/nemesis-scanner/nvd_cache.json` (per-user data dir). Offline mode reads this cache, so a machine that was once online keeps giving CVE results.

---

## 5. Website & Domain Intelligence

A dependency-free engine (`core/webintel.py`) with three depth levels:

| Level | What runs |
|---|---|
| `passive` | DNS records (A/AAAA/MX/TXT/NS/SOA/CAA via raw UDP packets), WHOIS (raw TCP port 43, IANA referral → registry), HTTP headers, TLS certificate details |
| `standard` | passive + technology fingerprinting (40+ signatures: servers, CMS, frameworks, CDN, WAF), security header audit, cookie flags, dangerous HTTP methods, 33 sensitive paths, IP geolocation (free ip-api.com), SPF/DMARC evaluation |
| `deep` | standard + subdomain discovery (certificate transparency via crt.sh + 80-prefix DNS wordlist, 20 parallel workers) + AXFR zone-transfer probing per nameserver |

**Access:** menu option 5, or Quick Check (option 4) for domains, or `web <domain>` command.

**Implementation notes:**

- DNS client encodes/decodes BER packets by hand — compression pointers and TXT multi-part strings handled
- WHOIS follows the IANA `whois:` referral to the authoritative registry, with a TLD→server fallback table
- Sensitive-path checks require content markers (e.g. `/.git/config` must contain `[core]`) so SPA catch-all routes do not produce false positives
- Zone-transfer success is a HIGH finding with the responding nameserver named

---

## 6. Deep Inspection Probes

Active probing beyond Nmap, run in a thread pool (never blocking the event loop):

| Probe | Target | Finding |
|---|---|---|
| FTP anonymous login | tcp/21 | HIGH if `230` login succeeds |
| HTTP security headers | web ports | missing HSTS/CSP/XFO/etc. by severity |
| Cookie flags | web ports | missing HttpOnly / Secure |
| Dangerous methods | web ports | PUT/DELETE/TRACE per Allow or OPTIONS |
| Sensitive paths | web ports | 33 paths with content verification |
| TLS protocol weaknesses | any TLS port | TLSv1 / TLSv1.1 still accepted |
| TLS cipher audit | any TLS port | RC4/3DES/MD5/NULL/export/anon suites |
| TLS certificate checks | any TLS port | expired, self-signed, untrusted, ≤14 days left |
| SNMP community check | udp/161 | default communities (`public`, `private`, …) accepted — real BER-encoded GetRequest, no library |

All probes are read-only. Nothing is written to the target.

---

## 7. Scan Diff & Attack Chains

### 7.1 Scan diff

```bash
python3 cli.py --diff old.json new.json
```

Compares services and findings between two saved reports:

- **Newly exposed services** — ports that answered now but not before
- **New vulnerabilities/findings** — keyed by CVE ID or check name
- **Resolved items** — findings that disappeared
- **Worsened severity** — same finding, higher severity

Works across report types (network scans and web-intel profiles) because it normalizes both formats. Also available interactively: menu 6 → option 3.

### 7.2 Attack-chain correlation

Findings are grouped into deterministic attack narratives (`core/attack_chain.py`):

| Chain | Trigger examples | Severity |
|---|---|---|
| Exposed management interface | admin console, Tomcat manager, Swagger, actuator | HIGH |
| Credential exposure | `.git/config`, `.env`, heap dumps, DB dumps | CRITICAL |
| Anonymous service access | anonymous FTP, default SNMP, server-status | HIGH |
| Legacy remote access | telnet, VNC, RDP exposure | MEDIUM |
| Email spoofing | missing/permissive SPF, DMARC p=none | MEDIUM |
| Weak transport | obsolete TLS, weak ciphers, cert problems | MEDIUM |
| DNS misconfiguration | AXFR allowed | HIGH |

Each chain ships with the matched evidence and a remediation-oriented narrative. Access: menu 6 → option 4.

---

## 8. Scheduled Scans

Schedules live in `schedules.json` inside the per-user data directory. No daemon is installed — execution happens only when something calls the scanner.

```bash
# Add via menu: 6 → 6 (hourly / daily / weekly / monthly)
# Or run due schedules from cron:
17 3 * * *  cd /path/to/CLI && /usr/bin/python3 cli.py --run-schedules
```

Behavior of `--run-schedules`:

1. Loads all schedules, checks `last_run` against cadence
2. Runs each due entry (web profile for domains)
3. Saves a JSON report to `reports/` per run
4. Records `last_run` on success

systemd-timer equivalent:

```ini
# ~/.config/systemd/user/nemesis-scan.timer
[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
```

---

## 9. Configuration & API Keys

### 9.1 The free tier (default)

Everything works with **zero configuration**: NVD (rate-limited), EPSS, KEV, ip-api.com, crt.sh. No key needed.

### 9.2 Personal keys (optional)

| Key | Benefit | Where |
|---|---|---|
| NVD | higher request rate limit | menu 7, or `NEMESIS_NVD_KEY` env var |
| Vulners | exploit references per CVE | menu 7, or `NEMESIS_VULNERS_KEY` env var |

Keys are stored in `settings.json` in the per-user data directory with restricted semantics (never in the repo, never in reports). Precedence: explicit argument > environment variable > saved settings > free tier.

### 9.3 JSON config file

```json
{
  "threads": 4,
  "mode": "full",
  "smtp": {
    "server": "smtp.example.com",
    "port": 587,
    "user": "alerts@example.com",
    "password": "app-password",
    "from": "scanner@example.com"
  }
}
```

```bash
python3 cli.py 10.0.0.5 --config scan.json --email boss@example.com
```

Explicit CLI flags always win over config values.

---

## 10. Reports & Output Formats

### JSON

Complete structured output: target, OS, timestamp, services, raw service data, module classification, vulnerabilities with CVE/CWE/CVSS vector/EPSS/KEV, and `_meta` (generator, version, author). Web-intel profiles additionally carry DNS, WHOIS, TLS, technologies, subdomains, findings.

### CSV

Columns: Proto/Port, Service, Product, Version, CVE, CWE, Severity, CVSS, CVSS Vector, EPSS %, KEV, Description, Exploit Links. Cells are neutralized against spreadsheet formula injection.

### HTML

Self-contained page with severity-colored rows, KEV/EPSS/exploit/CWE badges, summary box (totals + critical/high/KEV counts), and an authorship footer. All values auto-escaped (Jinja2 `autoescape=True`).

### Notification channels

- `--email ADDR` — HTML body, requires the `smtp` config block (STARTTLS)
- `--slack URL` — posts a summary message to a webhook

### Report locations

- Manual `-o BASE` → `BASE.json` / `.csv` / `.html` in the current directory
- `--auto-save` and interactive saves → `reports/<target>_<YYYYmmdd>_<HHMMSS>.<fmt>`
- Review results → `reports/<target>_review.json` (excluded from "latest report" lookups)

All writes are atomic (temp file + rename) — no half-written reports on crash.

---

## 11. Interactive Menu Map

```
Main Menu
├── 1  Scan a device or network        (quick/full/turbo/stealth/IPv6/custom)
├── 2  Check for vulnerabilities       (review saved / new vuln scan presets)
├── 3  Full attack surface analysis    (standard/aggressive/stealth/turbo)
├── 4  Quick check                     (auto device-vs-website flow)
├── 5  Website & domain intel          (passive/standard/deep)
├── 6  Reports & history               (open/diff/attack-chains/scheduler/rescan)
├── 7  API & data sources              (free status, add/remove keys)
├── 8  Update & maintenance            (git pull, pip install, pip list)
├── 9  About
└── 0  Exit
```

**Input handling:** numbers open submenus; `?` shows the beginner help card; `glossary` shows the term glossary; expert commands work directly: `4 example.com`, `scan 1.2.3.4`, `web example.com`, `check`, `vuln`, `full`, `reports`, `keys`, `update`, `about`, `exit`.

**Recent targets:** every scan records its target (up to 15). In any target prompt, press Enter on an empty line to get the numbered recent list.

---

## 12. Data Storage & Files

Per-user data directory (`~/.local/share/nemesis-scanner/` on Linux, `%LOCALAPPDATA%\nemesis-scanner\` on Windows):

| File | Purpose |
|---|---|
| `nvd_cache.json` | cached NVD responses (used by offline mode too) |
| `settings.json` | optional API keys |
| `recent_targets.json` | scan history (15 entries) |
| `schedules.json` | scheduled scans |
| `offline_cve_db.json` | snapshot metadata from offline DB updates |

Project directory:

| Path | Purpose |
|---|---|
| `reports/` | all saved reports |
| `core/static_vulns.json` | offline vulnerability signatures |
| `core/vulnerability/cpe.py` | product→CPE mapping table |
| `core/webintel.py` | website/domain intelligence engine |
| `core/scan_diff.py`, `core/attack_chain.py`, `core/schedules.py` | analysis modules |

---

## 13. Legal & Authorized Use

Nemesis Scanner performs **read-only** network probes: port scanning, DNS/WHOIS lookups, HTTP header analysis, TLS inspection. It never exploits, never writes to targets, never brute-forces credentials.

**Only run it against infrastructure you own or have documented written permission to assess.** Unauthorized scanning is illegal in most jurisdictions. You are solely responsible for compliance with all applicable laws and the rules of any network you touch.

The author is not liable for misuse. Redistribution of this software without the author's written permission is prohibited — see `LICENSE`.

---

*Nemesis Scanner 4.2.1 — Copyright © 2026 Erfan Nahidi*
