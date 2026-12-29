**یک آدرس بده، بقیه‌ش با خودم.**

### Downloads / دانلودها
| پلتفرم | فایل |
|---|---|
| Debian/Ubuntu | `.deb` |
| Fedora/RHEL | `.rpm` |
| Arch | `.pkg.tar.zst` |
| Linux binary (older CPUs, pre-AVX2) | `NemesisScanner-CLI-4.2.1-x86_64` |
| AppImage (modern CPUs) | `.AppImage` |
| Windows | `NemesisScanner.exe` |

**CPU note / سازگاری CPU:** اگر AppImage یا بسته‌ها روی سیستم قدیمی با `SIGILL` کرش کرد، از باینری standalone استفاده کن — روی Ivy Bridge build شده و روی هر CPU از SSE4.2 به بالا اجرا می‌شه.
If packages crash with SIGILL on older hardware, use the standalone `NemesisScanner-CLI-4.2.1-x86_64` binary (built on Ivy Bridge, runs from SSE4.2 up).

پیش‌نیاز: [Nmap](https://nmap.org/download.html)

### What's New in 4.2.1
- **پایداری اسکن** — Nmap همیشه با target اجرا می‌شه؛ رفع «unreachable» الکی
- **رفع کرش** — پارسر DNS خراب، گزارش‌های قدیمی، بخش‌های گمشده report
- **رفع false positive** — پاسخ خطای DNS دیگه zone transfer موفق نیست
- **CPE 2.2** — پشتیبانی از داده‌های advisory قدیمی
- **ماژول‌های Attack Surface** — دوباره کار می‌کنن (رفع عدم تطابق پورت)
- **امنیت** — ریدایرکت مقاوم به SSRF، WHOIS امن، فایل‌های خصوصی/اتمیک، بدون نشت سوکت
- **کارایی** — شمارش DNS و probe مسیرها موازی شد
- **۹۹ تست** (قبلاً ۵۴)

[تغییرات کامل ۴.۲.۱](https://github.com/ErfanNahidi/Nemesis-Scanner/blob/main/CLI/CHANGES_4.2.1_simple.md)

[راهنمای کامل](https://github.com/ErfanNahidi/Nemesis-Scanner/blob/main/CLI/MANUAL.md) · [English](https://github.com/ErfanNahidi/Nemesis-Scanner/blob/main/CLI/README.md) · [فارسی](https://github.com/ErfanNahidi/Nemesis-Scanner/blob/main/CLI/README_FA.md)

⚠️ فقط برای سیستم‌هایی که مالکشون هستی یا اجازه‌ی کتبی داری.

© 2026 Erfan Nahidi
