# Nemesis Scanner — What's New (Simple Version)
# نمیسس اسکنر — تغییرات به زبان ساده

**Version / نسخه: 4.2.0**
**Author / نویسنده: Erfan Nahidi — All rights reserved / تمامی حقوق محفوظ است**

---

## 1. Scanning a Website / اسکن وب‌سایت

**EN:** The scanner can now fully check a website. It finds the site's IP addresses, DNS records, owner information (WHOIS), security certificate details, what technologies the site uses (like WordPress, Nginx, Cloudflare), and where the server is located. Then it checks the site's security: missing protection headers, weak cookies, dangerous settings, exposed private files (like `.git/config` or `.env`), email security (SPF/DMARC), hidden subdomains, and DNS zone-transfer weaknesses.

**FA:** اسکنر حالا می‌تواند یک وب‌سایت را کامل بررسی کند. آدرس‌های IP سایت، رکوردهای DNS، اطلاعات مالک (WHOIS)، جزئیات گواهی امنیتی، تکنولوژی‌های استفاده‌شده (مثل WordPress، Nginx، Cloudflare) و موقعیت سرور را پیدا می‌کند. بعد امنیت سایت را چک می‌کند: هدرهای حفاظتی گمشده، کوکی‌های ضعیف، تنظیمات خطرناک، فایل‌های خصوصی در معرض دید (مثل `.git/config` یا `.env`)، امنیت ایمیل (SPF/DMARC)، زیردامنه‌های پنهان و ضعف zone transfer دی‌ان‌اس.

**How to use / نحوه استفاده:** Main menu → option 5 (Website & domain intel) → pick a level → type the domain.
منوی اصلی → گزینه ۵ → انتخاب سطح → وارد کردن دامنه.

---

## 2. Quick Check — One Address, Done / بررسی سریع — یک آدرس، تمام

**EN:** Don't know which scan to pick? Just use Quick Check (option 4). Type any address — an IP like `192.168.1.1` or a website like `example.com` — and the scanner automatically picks the right scan. For websites it runs BOTH the website check AND the classic port/vulnerability scan, so nothing is missing. At the end it explains the results in plain words: what the issues mean and why they matter.

**FA:** نمی‌دانی کدام اسکن را انتخاب کنی؟ فقط از Quick Check (گزینه ۴) استفاده کن. هر آدرسی بزن — یک IP مثل `192.168.1.1` یا یک سایت مثل `example.com` — و اسکنر خودش اسکن درست را انتخاب می‌کند. برای وب‌سایت‌ها هم بررسی وب و هم اسکن کلاسیک پورت/آسیب‌پذیری را با هم اجرا می‌کند تا چیزی از قلم نیفتد. در پایان هم نتایج را با زبان ساده توضیح می‌دهد: یافته‌ها چه معنایی دارند و چرا مهم‌اند.

---

## 3. Recent Targets / اهداف قبلی

**EN:** Every target you scan is remembered. In any scan menu, just press **Enter** on an empty target line and a numbered list of your previous targets appears — type a number to pick one. Works everywhere: network scans, website scans, and Quick Check. Up to 15 targets are saved.

**FA:** هر هدفی که اسکن کنی به خاطر سپرده می‌شود. در هر منوی اسکن، فقط در خط خالیِ هدف **Enter** بزن تا لیست شماره‌دار اهداف قبلی ظاهر شود — با تایپ شماره انتخابش کن. همه‌جا کار می‌کند: اسکن شبکه، اسکن وب‌سایت و Quick Check. تا ۱۵ هدف ذخیره می‌شود.

---

## 4. Smarter Vulnerability Matching / تطبیق هوشمند آسیب‌پذیری

**EN:** Before, the scanner searched vulnerabilities by simple keywords, which gave many wrong results. Now it maps each found software to its exact official ID (CPE) and asks the national vulnerability database (NVD) precisely. Then it double-checks that the software version is really inside the affected range. Result: far fewer false alarms.

**FA:** قبلاً اسکنر آسیب‌پذیری‌ها را با کلیدواژه ساده جستجو می‌کرد که نتایج اشتباه زیادی می‌داد. حالا هر نرم‌افزار پیدا‌شده را به شناسه رسمی دقیقش (CPE) تبدیل می‌کند و دقیقاً از پایگاه ملی آسیب‌پذیری‌ها (NVD) می‌پرسد. بعد دوباره چک می‌کند که نسخه نرم‌افزار واقعاً در بازه آسیب‌پذیر باشد. نتیجه: هشدارهای کاذب خیلی کمتر.

---

## 5. EPSS + KEV — Which Bugs Really Matter / کدام باگ‌ها واقعاً مهم‌اند

**EN:** Every vulnerability now shows two extra signals: **EPSS** = the real-world probability that this bug gets exploited in the next 30 days, and **KEV** = whether it is in CISA's list of vulnerabilities being actively exploited right now. Instead of a long flat list, you instantly see which 2-3 issues need fixing today.

**FA:** هر آسیب‌پذیری حالا دو سیگنال اضافه نشان می‌دهد: **EPSS** = احتمال واقعی اینکه این باگ در ۳۰ روز آینده exploit شود، و **KEV** = اینکه آیا در لیست CISA از آسیب‌پذیری‌هایی که الان فعالانه exploit می‌شوند هست یا نه. به‌جای یک لیست طولانی، فوراً می‌بینی کدام ۲-۳ مورد باید امروز رفع شوند.

---

## 6. Compare Two Scans (Scan Diff) / مقایسه دو اسکن

**EN:** Run a scan today, another next week, then compare them. The scanner shows exactly what changed: newly opened ports, new vulnerabilities, fixed issues, and problems that got worse. This is the most important signal in security — changes.

**FA:** امروز یک اسکن بزن، هفته بعد یکی دیگر، بعد مقایسه‌شان کن. اسکنر دقیقاً نشان می‌دهد چه چیزی تغییر کرده: پورت‌های تازه‌بازشده، آسیب‌پذیری‌های جدید، موارد رفع‌شده و مشکلاتی که بدتر شده‌اند. این مهم‌ترین سیگنال امنیتی است — تغییرات.

**Where / کجا:** Menu 6 (Reports & history) → option 3, or command line: `cli.py --diff old.json new.json`
منوی ۶ → گزینه ۳، یا در خط فرمان: `cli.py --diff old.json new.json`

---

## 7. Attack Path Stories / داستان مسیر حمله

**EN:** Instead of 40 separate findings, this feature connects them into simple attack stories: "A management panel is exposed AND security headers are missing — here is how an attacker would use both together, and here is what breaks the chain." It turns a confusing list into a clear to-do list.

**FA:** به‌جای ۴۰ یافته جدا از هم، این قابلیت آن‌ها را به داستان‌های ساده حمله تبدیل می‌کند: «یک پنل مدیریتی در معرض دید است و هدرهای امنیتی هم گمشده‌اند — مهاجم چطور از هر دو با هم استفاده می‌کند و چه چیزی زنجیره را می‌شکند.» لیست گیج‌کننده را به یک لیست کار مشخص تبدیل می‌کند.

**Where / کجا:** Menu 6 (Reports & history) → option 4.
منوی ۶ → گزینه ۴.

---

## 8. Scheduled Scans / اسکن دوره‌ای

**EN:** Add a target once, choose how often to check it (hourly/daily/weekly/monthly), and let your system's scheduler run it. No background daemon is installed — the scanner only runs when cron or systemd-timer calls it. Results save to `reports/` automatically.

**FA:** یک بار هدف را اضافه کن، انتخاب کن هر چند وقت یک‌بار بررسی شود (ساعتی/روزانه/هفتگی/ماهانه) و بگذار زمان‌بند سیستمت اجرایش کند. هیچ daemon پس‌زمینه‌ای نصب نمی‌شود — اسکنر فقط وقتی اجرا می‌شود که cron یا systemd-timer صدا بزند. نتایج خودکار در `reports/` ذخیره می‌شوند.

**Where / کجا:** Menu 6 → option 6, or command line: `cli.py --run-schedules`
منوی ۶ → گزینه ۶، یا در خط فرمان: `cli.py --run-schedules`

---

## 9. Free API System / سیستم API رایگان

**EN:** Everything works out of the box with **no API key at all** — NVD, EPSS, and CISA KEV are free public services. If you want faster requests, you can add your own NVD key; if you want exploit details, add a Vulners key. Keys are saved securely on your machine and shown in a status menu.

**FA:** همه‌چیز بدون هیچ API key کار می‌کند — NVD، EPSS و CISA KEV سرویس‌های عمومی رایگان‌اند. اگر درخواست سریع‌تر می‌خواهی، می‌توانی NVD key خودت را اضافه کنی؛ اگر جزئیات exploit می‌خواهی، Vulners key اضافه کن. کلیدها به‌صورت امن روی سیستمت ذخیره می‌شوند و در منوی وضعیت نمایش داده می‌شوند.

**Where / کجا:** Menu 7 (API & data sources).
منوی ۷.

---

## 10. Reports & History Menu / منوی گزارش‌ها و تاریخچه

**EN:** All your saved reports in one place: open the latest, pick one by name, rescan a previous target, compare two reports, view attack paths, or manage schedules. Reports include authorship metadata (generated by Nemesis Scanner, author: Erfan Nahidi).

**FA:** همه گزارش‌های ذخیره‌شده در یک جا: باز کردن آخرین گزارش، انتخاب با نام، اسکن مجدد هدف قبلی، مقایسه دو گزارش، دیدن مسیرهای حمله، یا مدیریت زمان‌بندی. گزارش‌ها شامل اطلاعات نویسندگی هستند (ساخته‌شده توسط Nemesis Scanner، نویسنده: Erfan Nahidi).

---

## 11. Menu for Everyone / منو برای همه

**EN:** Every menu option now has two layers: a plain-language description for beginners, plus a small technical note in parentheses for experts (ports, timing, tools). Press `?` for a help card that explains where to start. Type `glossary` for simple definitions of security terms (port, CVE, CVSS, WAF, ...).

**FA:** هر گزینه منو حالا دو لایه دارد: توضیح با زبان ساده برای مبتدی‌ها، و یک یادداشت فنی کوچک در پرانتز برای حرفه‌ای‌ها (پورت‌ها، زمان‌بندی، ابزارها). `?` را بزن تا کارت راهنما نشان بدهد از کجا شروع کنی. `glossary` را تایپ کن تا تعریف ساده اصطلاحات امنیتی را ببینی (پورت، CVE، CVSS، WAF و...).

**Expert shortcuts / میانبرهای حرفه‌ای:** On the main menu you can type commands directly:
در منوی اصلی می‌توانی مستقیم دستور تایپ کنی:
- `4 example.com` → Quick Check right away / بررسی سریع فوری
- `scan 192.168.1.10` → go straight to network scan / مستقیم به اسکن شبکه
- `web example.com` → go straight to website intel / مستقیم به هوش وب

---

## 12. Bug Fixes Since 4.1.1 / رفع باگ‌ها از نسخه ۴.۱.۱

**EN:**
- Scanning a range of addresses (like `192.168.1.0/24`) used to fail silently — fixed.
- Scans without admin/root rights used to fail completely — now they automatically use safe settings.
- IPv6 scans work, including the fallback path.
- Certificate checks now really verify expiry and self-signed certificates.
- HTML reports are protected against injected malicious content; CSV reports are protected against spreadsheet formula attacks.
- Unknown command-line options now show an error instead of being silently ignored.
- `--config`, `--email`, and `--slack` options now actually work.
- Reports are written safely (no half-written files on crash).
- 54 automated tests now protect the project (was 2).

**FA:**
- اسکن بازه آدرس (مثل `192.168.1.0/24`) بی‌صدا شکست می‌خورد — رفع شد.
- اسکن بدون دسترسی admin/root کاملاً شکست می‌خورد — حالا خودش از تنظیمات امن استفاده می‌کند.
- اسکن IPv6 کار می‌کند، شامل مسیر fallback.
- بررسی گواهی‌ها حالا واقعاً انقضا و self-signed بودن را چک می‌کند.
- گزارش‌های HTML در برابر تزریق محتوای مخرب محافظت می‌شوند؛ گزارش‌های CSV در برابر حمله فرمول صفحه‌گسترده.
- گزینه‌های ناشناخته خط فرمان حالا خطا می‌دهند به‌جای نادیده‌گرفتن.
- گزینه‌های `--config`، `--email` و `--slack` حالا واقعاً کار می‌کنند.
- گزارش‌ها به‌صورت امن نوشته می‌شوند (فایل نیمه‌کاره در صورت کرش نمی‌ماند).
- ۵۴ تست خودکار حالا از پروژه محافظت می‌کنند (قبلاً ۲ بود).

---

## 13. Your Name Is Protected / نام شما محافظت می‌شود

**EN:** Your name (Erfan Nahidi) and copyright are now written into the top of every source file, inside every generated report, and on the About page. The LICENSE file clearly forbids redistribution without your written permission and explains how to report stolen copies. This does not make copying impossible, but it makes proving ownership and filing takedowns (like GitHub DMCA) straightforward.

**FA:** نام شما (عرفان ناهیدی) و کپی‌رایت حالا در بالای هر فایل سورس، داخل هر گزارش تولیدشده و در صفحه About نوشته شده است. فایل LICENSE به‌وضوح بازنشر بدون اجازه کتبی شما را ممنوع کرده و راه گزارش کپی‌های دزدیده‌شده را توضیح می‌دهد. این کار کپی‌کردن را ناممکن نمی‌کند، اما اثبات مالکیت و ثبت شکایت (مثل DMCA گیت‌هاب) را ساده می‌کند.

---

## 14. Version Tag / تگ نسخه

**EN:** Version 4.2.0 is committed and tagged locally as `v4.2.0`. **Nothing was pushed to GitHub** — publishing happens only when you decide.

**FA:** نسخه ۴.۲.۰ commit و به‌صورت محلی با تگ `v4.2.0` علامت خورده است. **هیچ چیزی به گیت‌هاب push نشده** — انتشار فقط وقتی است که خودت تصمیم بگیری.

---

*Generated for Nemesis Scanner 4.2.0 — Copyright (c) 2026 Erfan Nahidi*
*ساخته‌شده برای نمیسس اسکنر ۴.۲.۰ — کپی‌رایت ۲۰۲۶ عرفان ناهیدی*
