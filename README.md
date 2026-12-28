<div align="center">

# 🔴 Nemesis Scanner

### The security scanner that's simple for beginners, powerful for experts

**Type one address. We handle the rest.**

An IP or a domain — the scanner figures out what to do.

English | [فارسی](README_FA.md)

</div>

---

## Why Nemesis?

With typical security tools:

- ❌ You must memorize 50 flags and arguments
- ❌ Output is a wall of text only specialists understand
- ❌ One tool for servers, another for websites, another for WHOIS
- ❌ Most demand an API key before you start

With Nemesis:

- ✅ **Type one address, press Enter, done** — the right flow picks itself
- ✅ Results explained in **plain language**: what it means and why it matters
- ✅ Servers, websites, domains, subdomains — one tool
- ✅ **Completely free** — no API key required

---

## At a Glance

### Main Menu
Every option has two layers: a plain description to start with, a technical note for experts

![Main Menu](screenshots/main_menu.png)

### Website Intelligence Report
IPs, DNS, domain owner, TLS certificate, technologies, and vulnerabilities — all automatic

![Web Report](screenshots/web_report.png)

### Beginner Help Card
Press `?` and everything gets explained — including a plain-language security glossary

![Help Card](screenshots/help_card.png)

---

## What It Does

| 🔍 Feature | 📖 Meaning |
|---|---|
| **Port & service scanning** | Open doors on a device + the software behind each one |
| **Vulnerability detection** | Exact software-to-CVE matching against the national database — no false alarms |
| **Real-world prioritization** | EPSS + KEV: which bugs are being exploited *right now* |
| **Full web intelligence** | WHOIS, DNS, hidden subdomains, TLS certificates, WAF/CDN detection |
| **Website security audit** | 33 sensitive paths, security headers, cookies, SPF/DMARC |
| **Scan diff** | What opened and what got fixed since your last scan |
| **Attack-path stories** | Scattered findings become a "how they'd get in" narrative |
| **Scheduled scans** | Add a target once; it checks itself daily/weekly |
| **JSON/CSV/HTML reports** | With CWE, CVSS vectors, and KEV badges |

---

## Start in 30 Seconds

```bash
# Requirements: Python 3 + Nmap
pip install -r requirements.txt

# Run
python3 cli.py
```

Then on the main menu:

- Pick **option 4** (Quick Check) → type an address → done
- Experts can type directly: `4 example.com` or `scan 192.168.1.10`

---

## Two Languages in One Menu

**For beginners:** every option carries one plain sentence. `?` opens the help card. `glossary` explains the terms: what's a port? What's a CVE? What does CVSS 9 mean?

**For experts:** technical notes beside every option (ports, timing, tools). Direct commands on the menu: `scan`, `web`, `check`, `full`, `reports`. Full CLI with `--diff`, `--run-schedules`, `--config`.

---

## Truly Free

No API key needed. NVD (the national vulnerability database), EPSS, and CISA's KEV list are all free and work out of the box.

Want faster requests or exploit details later? Add your own key from the **API & data sources** menu — stored securely on your machine.

---

## Install

### Linux (ready-made packages)

```bash
# Debian/Ubuntu
sudo apt install ./dist/nemesis-scanner-cli_4.2.0_amd64.deb

# Fedora
sudo dnf install ./dist/nemesis-scanner-cli-4.2.0-1.x86_64.rpm

# Arch
sudo pacman -U ./dist/nemesis-scanner-cli-4.2.0-1-x86_64.pkg.tar.zst

# AppImage (any distro)
chmod +x dist/NemesisScanner-CLI-4.2.0-x86_64.AppImage
./dist/NemesisScanner-CLI-4.2.0-x86_64.AppImage
```

### Windows
Grab `NemesisScanner-CLI.exe` from the Releases page (coming soon) — or run with Python:
```powershell
pip install -r requirements.txt
python cli.py
```

### From source
```bash
git clone https://github.com/ErfanNahidi/Nemesis-Scanner.git
cd Nemesis-Scanner/CLI
pip install -r requirements.txt
python3 cli.py
```

**Requirement:** Nmap installed on the system (`sudo apt install nmap` / `winget install nmap`)

---

## Who Is It For?

- 🏢 **Network admins** who want to know which doors their servers left open
- 🌐 **Website owners** who don't know what their site leaks
- 🎓 **Students & security learners** who want to understand, not just run tools
- 🔧 **Security professionals** who want a fast recon workflow

---

## ⚠️ Authorized Use Only

This tool is built for **systems you own** or have **written permission** to test. Unauthorized scanning is illegal. All probes are read-only and never modify the target.

---

## Author

**Erfan Nahidi** — Virtualization & Infrastructure Administrator
GitHub: [ErfanNahidi/Nemesis-Scanner](https://github.com/ErfanNahidi/Nemesis-Scanner)

© 2026 Erfan Nahidi — personal project, all rights reserved.

---

<div align="center">

**[⬇ Download v4.2.0](https://github.com/ErfanNahidi/Nemesis-Scanner/releases)** ·
**[📖 Full Manual](MANUAL.md)** ·
**[🇮🇷 فارسی](README_FA.md)**

</div>
