# Nemesis Scanner CLI 4.2.0

Copyright (c) 2026 Erfan Nahidi. Personal project - all rights reserved.

## Security engine upgrades

- **Exact CPE-based CVE matching**: discovered products map to CPE entries and NVD results
  are post-filtered by affected version ranges, removing keyword-search false positives.
- **EPSS + CISA KEV enrichment**: every CVE shows real-world exploitation likelihood and
  Known-Exploited-Vulnerability status for prioritization that matters.
- **Website & domain intelligence core** (`core/webintel.py`, dependency-free):
  raw-packet DNS enumeration, WHOIS over TCP port 43, TLS certificate analysis,
  technology/WAF fingerprinting, IP geolocation, SPF/DMARC evaluation, subdomain
  discovery via certificate transparency plus DNS wordlist, and AXFR zone-transfer probing.
- **Deep web hardening checks**: security headers, cookie flags, dangerous HTTP methods,
  33 sensitive paths with content-marker verification, weak TLS protocol/cipher detection.
- **Real SNMP probing**: BER-encoded GetRequest packets verify default community strings
  without any external library.

## New workflows

- **Quick Check**: one address, the right flow is picked automatically (device vs website),
  with a plain-language summary of what the findings mean.
- **Scan diff**: compare two saved reports and see newly exposed services, new findings,
  resolved issues, and severity increases (`cli.py --diff OLD.json NEW.json`).
- **Attack-path correlation**: findings are grouped into attack-chain narratives with the
  evidence attached - the "how would someone actually get in" view.
- **Scan scheduler**: recurring checks stored in the per-user data directory, executed by
  `cli.py --run-schedules` from cron or a systemd timer. No background daemon.
- **Reports & History menu**: open the latest report, pick by name, rescan a previous target.
- **API & data sources menu**: free by default (NVD, EPSS, KEV need no key); optional
  personal NVD/Vulners keys persist in settings and raise rate limits.

## Interface

- Dual-level menu text: a plain-language description for newcomers plus a dim technical
  note (ports, timing, tools) for experts on every option.
- Help card (`?`) and a 14-term plain-language glossary (`glossary`).
- Expert commands on the main menu: `4 example.com`, `scan 1.2.3.4`, `web example.com`,
  `check`, `vuln`, `full`, `reports`, `keys`, `update`, `about`, `exit`.
- Reports carry CWE, CVSS vectors, EPSS percentiles, and KEV badges in console, CSV, and HTML.

## Fixes carried since 4.1.1

- CIDR targets, unprivileged scans (no root required for -O/-sS; automatic fallbacks),
  IPv6 fallback, TLS certificate verification, honest auto-save messaging, HTML report
  auto-escaping, CSV formula-injection neutralization, atomic report writes, strict CLI
  argument parsing, working `--config` / `--email` / `--slack`, and 41 unit tests.
