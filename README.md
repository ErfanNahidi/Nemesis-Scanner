<div align="center">

# 🔴 Nemesis Scanner

### Type one address. We handle the rest.

**Free security scanner for servers, websites, and networks — simple for beginners, powerful for experts**

English · [فارسی](README_FA.md) · [Full Manual](MANUAL.md)

</div>

> 💻 Prefer a GUI? There's a graphical version too: [Nemesis Scanner GUI](https://github.com/ErfanNahidi/Nemesis-Scanner-GUI)

---

## Why Nemesis?

Typical security tools bury you in flags and return walls of text only specialists can read.

Nemesis doesn't:

- 🎯 **Type one address, press Enter, done** — the right flow picks itself
- 💬 Results explained in **plain language**: what it means and why it matters
- 🧰 Servers, websites, domains, subdomains — one tool
- 🆓 **Completely free** — no API key required

---

## What It Does

**Port & service scanning** — Open doors on a device and the software behind each one.

**Evidence-based vulnerability detection** — Exact product/version matching against NVD and local advisories. A CVE is confirmed only when the detected vendor/product is named by the CVE configuration, the version falls inside an affected range, and no explicit non-vulnerable CPE excludes it. No keyword-guessing, no false alarms.

**Real-world prioritization** — Doesn't just say "50 bugs"; tells you **fix these 3 today**. EPSS and KEV are properties of the CVE record, never treated as proof that your target is vulnerable.

**Full web intelligence** — Domain owner (WHOIS), DNS records, hidden subdomains, TLS certificates, technology and WAF detection.

**Website security audit** — 33 sensitive paths, security headers, cookies, email security (SPF/DMARC).

**Scan diff** — What opened and what got fixed since your last scan.

**Attack-path stories** — Scattered findings become a "how they'd get in" narrative.

**Scheduled scans** — Add a target once; it checks itself daily or weekly.

**Full reports** — JSON / CSV / HTML with complete technical detail.

---

## 30 Seconds to Your First Scan

```bash
pip install -r requirements.txt
python3 cli.py
```

Pick **option 4** (Quick Check) → type an address → done.

That's it.

---

## Two Worlds in One Menu

**New to security?** Every option has one plain sentence. Press `?` for the help card. Type `glossary` for plain definitions: what's a port? What's a CVE?

**Expert?** Technical notes beside every option. Type direct commands: `scan 1.2.3.4` or `web example.com`. Full CLI with `--diff` and `--run-schedules`.

---

## What's New in 4.2.1

- **Scan reliability:** Nmap is now always invoked with the target; hosts no longer look unreachable because of a missing argument.
- **Crash fixes:** malformed DNS responses, legacy saved reports, and missing report sections no longer raise exceptions.
- **False-positive fix:** a short DNS error reply is no longer reported as a successful zone transfer.
- **CPE 2.2 support** for legacy advisory data.
- **Attack-surface modules** are populated again (string/integer port mismatch fixed).
- **Security hardening:** SSRF-safe redirects, CR/LF-safe WHOIS, private/atomic history and schedule files, no socket leaks.
- **Performance:** DNS enumeration and sensitive-path probes run concurrently in bounded pools.
- **99 automated tests** (up from 54).

Full details: [4.2.1 changelog](CHANGES_4.2.1_simple.md)

---

## Install

```bash
# Debian/Ubuntu
sudo apt install ./dist/nemesis-scanner-cli_4.2.1_amd64.deb

# Fedora
sudo dnf install ./dist/nemesis-scanner-cli-4.2.1-1.x86_64.rpm

# Arch
sudo pacman -U ./dist/nemesis-scanner-cli-4.2.1-1-x86_64.pkg.tar.zst

# Or from source
git clone https://github.com/ErfanNahidi/Nemesis-Scanner.git
cd Nemesis-Scanner/CLI && pip install -r requirements.txt && python3 cli.py
```

**Requirement:** Nmap installed on the system.

More details: [Full Manual](MANUAL.md)

---

## Truly Free

The national vulnerability database (NVD), EPSS, and CISA's KEV list are all free and work with no key. Want faster requests or exploit details later? Add your own key from the **API & data sources** menu — stored securely on your machine.

---

## Who Is It For?

🏢 Network admins checking which doors their servers left open
🌐 Website owners checking what their site leaks
🎓 Security students who want to learn for real
🔧 Professionals who want a fast recon workflow

---

## ⚠️ Authorized Use Only

Built for **systems you own** or have **written permission** to test. Unauthorized scanning is illegal. All probes are read-only.

---

<div align="center">

**Author: Erfan Nahidi** · [GitHub](https://github.com/ErfanNahidi/Nemesis-Scanner)
© 2026 — personal project, all rights reserved.

English · [فارسی](README_FA.md) · [Full Manual](MANUAL.md)

</div>
