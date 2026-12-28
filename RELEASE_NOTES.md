**یک آدرس بده، بقیه‌ش با خودم.**

### Downloads / دانلودها
| پلتفرم | فایل |
|---|---|
| Debian/Ubuntu | `.deb` |
| Fedora/RHEL | `.rpm` |
| Arch | `.pkg.tar.zst` |
| Linux binary (older CPUs, pre-AVX2) | `NemesisScanner-CLI-4.2.0-x86_64` |
| AppImage (modern CPUs) | `.AppImage` |
| Windows | `NemesisScanner.exe` |

**CPU note / سازگاری CPU:** اگر AppImage یا بسته‌ها روی سیستم قدیمی با `SIGILL` کرش کرد، از باینری standalone استفاده کن — روی Ivy Bridge build شده و روی هر CPU از SSE4.2 به بالا اجرا می‌شه.
If packages crash with SIGILL on older hardware, use the standalone `NemesisScanner-CLI-4.2.0-x86_64` binary (built on Ivy Bridge, runs from SSE4.2 up).

پیش‌نیاز: [Nmap](https://nmap.org/download.html)

### What's New
- **تحلیل وب‌سایت** — WHOIS، DNS، TLS، ساب‌دامین، ۳۳ مسیر حساس، SPF/DMARC
- **تطبیق دقیق CVE** — با CPE + اولویت‌بندی EPSS/KEV
- **Quick Check** — یک آدرس، مسیر خودش انتخاب می‌شه
- **Scan Diff** — مقایسه‌ی دو اسکن
- **Attack Path** — یافته‌ها به روایت حمله تبدیل می‌شن
- **اسکن دوره‌ای** — با cron، بدون daemon
- **رایگان** — بدون API Key

۲۰ باگ رفع شد · ۵۴ تست

[راهنمای کامل](https://github.com/ErfanNahidi/Nemesis-Scanner/blob/main/CLI/MANUAL.md) · [فارسی](https://github.com/ErfanNahidi/Nemesis-Scanner/blob/main/CLI/README.md) · [English](https://github.com/ErfanNahidi/Nemesis-Scanner/blob/main/CLI/README_EN.md)

⚠️ فقط برای سیستم‌هایی که مالکشون هستی یا اجازه‌ی کتبی داری.

© 2026 Erfan Nahidi
