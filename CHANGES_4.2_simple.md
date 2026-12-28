# Nemesis Scanner — تغییرات نسخه ۴.۲.۰ (به زبان ساده)

**نسخه:** 4.2.0 · **نویسنده:** Erfan Nahidi © 2026

---

## ۱. تحلیل وب‌سایت

**EN:** The scanner now fully profiles a website: IP addresses, DNS records, owner info (WHOIS), TLS certificate details, technologies in use (WordPress, Nginx, Cloudflare, ...), and server location. Then it audits security: missing headers, weak cookies, dangerous settings, exposed private files (`.git/config`, `.env`), email security (SPF/DMARC), hidden subdomains, and DNS zone-transfer weaknesses.

**FA:** اسکنر حالا یه وب‌سایت رو کامل آنالیز می‌کنه: IP address ها، رکوردهای DNS، اطلاعات مالک (WHOIS)، جزئیات گواهی TLS، تکنولوژی‌هایی که استفاده می‌شه (WordPress، Nginx، Cloudflare و...) و موقعیت سرور. بعدش امنیتش رو چک می‌کنه: header های گمشده، cookie های ضعیف، تنظیمات خطرناک، فایل‌های خصوصی expose شده (مثل `.git/config` و `.env`)، امنیت ایمیل (SPF/DMARC)، ساب‌دامین‌های مخفی و ضعف zone transfer.

**استفاده:** منوی اصلی → گزینه ۵ → انتخاب سطح → وارد کردن دامنه.

---

## ۲. Quick Check — یه آدرس، تموم

**EN:** Don't know which scan to pick? Use Quick Check (option 4). Type any address — an IP or a website — and the scanner picks the right flow automatically. For websites it runs BOTH the website analysis AND the classic port/vulnerability scan, so nothing is missing. At the end it explains results in plain words.

**FA:** نمی‌دونی کدوم اسکن رو انتخاب کنی؟ از Quick Check (گزینه ۴) استفاده کن. هر آدرسی بده — IP یا سایت — اسکنر خودش مسیر درست رو انتخاب می‌کنه. برای وب‌سایت‌ها هم تحلیل وب و هم اسکن کلاسیک پورت/آسیب‌پذیری رو با هم اجرا می‌کنه که چیزی از قلم نیفته. آخرش هم نتیجه‌ها رو با زبان ساده توضیح می‌ده.

---

## ۳. هدف‌های اخیر

**EN:** Every target you scan is remembered. In any scan menu, press **Enter** on an empty target line and a numbered list of previous targets appears — type a number to pick one. Works everywhere. Up to 15 targets are saved.

**FA:** هر هدفی که اسکن کنی به خاطر سپرده می‌شه. توی هر منوی اسکن، روی خط خالیِ هدف **Enter** بزن تا لیست شماره‌دار هدف‌های قبلی ظاهر بشه — با تایپ شماره انتخابش کن. همه‌جا کار می‌کنه. تا ۱۵ هدف ذخیره می‌شه.

---

## ۴. تطبیق هوشمند آسیب‌پذیری

**EN:** Before, the scanner searched vulnerabilities by simple keywords, which gave many wrong results. Now it maps each found software to its exact official ID (CPE) and queries NVD precisely, then double-checks that the discovered version is really inside the affected range. Result: far fewer false alarms.

**FA:** قبلاً اسکنر آسیب‌پذیری‌ها رو با keyword ساده سرچ می‌کرد که نتیجه‌های اشتباه زیادی می‌داد. حالا هر نرم‌افزار پیدا شده رو به شناسه‌ی رسمی دقیقش (CPE) تبدیل می‌کنه و دقیق از NVD می‌پرسه، بعد دوباره چک می‌کنه که نسخه‌ی پیدا شده واقعاً توی بازه‌ی آسیب‌پذیر باشه. نتیجه: هشدار الکی خیلی کمتر.

---

## ۵. EPSS + KEV — کدوم باگ‌ها واقعاً مهمن؟

**EN:** Every vulnerability now shows two extra signals: **EPSS** = the real-world probability of exploitation in the next 30 days, and **KEV** = whether it's in CISA's list of actively exploited bugs right now. Instead of a long flat list, you instantly see which 2-3 issues need fixing today.

**FA:** هر آسیب‌پذیری حالا دو تا سیگنال اضافه داره: **EPSS** = احتمال واقعی اینکه این باگ توی ۳۰ روز آینده exploit بشه، و **KEV** = اینکه توی لیست CISA از باگ‌هایی که الان فعالانه exploit می‌شن هست یا نه. به‌جای یه لیست طولانی، فوراً می‌بینی کدوم ۲-۳ تا مورد باید امروز رفع بشن.

---

## ۶. مقایسه دو اسکن (Scan Diff)

**EN:** Run a scan today, another next week, then compare them. The scanner shows exactly what changed: newly opened ports, new vulnerabilities, fixed issues, and problems that got worse. Changes are the most important signal in security.

**FA:** امروز یه اسکن بزن، هفته‌ی بعد یه یکی دیگه، بعد مقایسه‌شون کن. اسکنر دقیقاً نشون می‌ده چی تغییر کرده: پورت‌های جدید باز شده، آسیب‌پذیری‌های جدید، موارد رفع شده و مشکلاتی که بدتر شدن. توی امنیت، «تغییر» مهم‌ترین سیگناله.

**استفاده:** منوی ۶ → گزینه ۳، یا توی ترمینال: `cli.py --diff old.json new.json`

---

## ۷. مسیر حمله (Attack Path)

**EN:** Instead of 40 separate findings, this connects them into simple attack stories: "A management panel is exposed AND security headers are missing — here's how an attacker uses both together, and here's what breaks the chain." A confusing list becomes a clear to-do list.

**FA:** به‌جای ۴۰ تا یافته‌ی جدا از هم، این قابلیت‌شون به روایت ساده‌ی حمله تبدیل می‌کنه: «یه پنل ادمین expose شده و security header ها هم گمشده‌ن — مهاجم چطور از هر دو با هم استفاده می‌کنه و چه چیزی زنجیره رو می‌شکنه.» یه لیست گیج‌کننده تبدیل می‌شه به یه to-do list واضح.

**استفاده:** منوی ۶ → گزینه ۴.

---

## ۸. اسکن دوره‌ای

**EN:** Add a target once, choose how often to check it (hourly/daily/weekly/monthly), and let your system's scheduler run it. No background daemon is installed — the scanner only runs when cron or systemd-timer calls it. Results save to `reports/` automatically.

**FA:** یه بار هدف رو اضافه کن، انتخاب کن هر چند وقت یه بار چک بشه (ساعتی/روزانه/هفتگی/ماهانه) و بذار scheduler سیستمت اجراش کنه. هیچ daemon پس‌زمینه‌ای نصب نمی‌شه — اسکنر فقط وقتی اجرا می‌شه که cron یا systemd-timer صداش کنه. نتیجه‌ها خودکار توی `reports/` ذخیره می‌شن.

**استفاده:** منوی ۶ → گزینه ۶، یا توی ترمینال: `cli.py --run-schedules`

---

## ۹. سیستم API رایگان

**EN:** Everything works out of the box with **no API key at all** — NVD, EPSS, and CISA KEV are free public services. For faster requests add your own NVD key; for exploit details add a Vulners key. Keys are stored securely on your machine and shown in a status menu.

**FA:** همه‌چیز بدون هیچ API Key کار می‌کنه — NVD، EPSS و CISA KEV سرویس‌های عمومی رایگانن. اگه درخواست سریع‌تر می‌خوای، NVD key خودت رو اضافه کن؛ اگه جزئیات exploit می‌خوای، Vulners key اضافه کن. key ها امن روی سیستمت ذخیره می‌شن و توی منوی وضعیت نشون داده می‌شن.

**استفاده:** منوی ۷.

---

## ۱۰. منوی گزارش‌ها و تاریخچه

**EN:** All saved reports in one place: open the latest, pick one by name, rescan a previous target, compare two reports, view attack paths, or manage schedules.

**FA:** همه‌ی report های ذخیره شده توی یه جا: باز کردن آخرین report، انتخاب با اسم، اسکن دوباره‌ی هدف قبلی، مقایسه‌ی دو report، دیدن مسیرهای حمله، یا مدیریت schedule ها.

---

## ۱۱. منو برای همه

**EN:** Every option now has two layers: a plain-language description for beginners plus a small technical note for experts (ports, timing, tools). Press `?` for a help card. Type `glossary` for simple definitions of security terms.

**FA:** هر گزینه‌ی منو حالا دو لایه داره: یه توضیح ساده برای تازه‌کارها و یه یادداشت فنی کوچیک برای متخصص‌ها (پورت‌ها، timing، ابزارها). `?` رو بزن تا کارت راهنما بیاد. `glossary` رو تایپ کن تا معنی ساده‌ی اصطلاح‌های امنیتی رو ببینی.

**میانبرهای حرفه‌ای (توی منوی اصلی):**
- `4 example.com` → Quick Check فوری
- `scan 192.168.1.10` → مستقیم بروی اسکن شبکه
- `web example.com` → مستقیم بروی تحلیل وب

---

## ۱۲. رفع باگ‌ها از ۴.۱.۱

**EN:** **20 bugs fixed in total.** The 5 most important:

1. **Address ranges silently failed** — scanning `192.168.1.0/24` produced nothing with no error. Fixed.
2. **Scans without root crashed** — now the scanner automatically drops to safe settings.
3. **Certificate checks did nothing** — expiry/self-signed checks never ran due to broken verification. Now they work.
4. **False "saved" message** — auto-save claimed success even when no file existed. Now it tells the truth.
5. **Security holes in reports** — HTML reports could execute injected content (XSS); CSV could run formulas in Excel. Both neutralized.

Plus: IPv6 fallback, working `--config`/`--email`/`--slack`, strict CLI parsing, atomic report writes, and 54 automated tests (was 2).

**FA:** **در مجموع ۲۰ تا باگ رفع شد.** ۵ تای مهم:

1. **بازه‌ی آدرس‌ها بی‌صدا fail می‌شد** — اسکن `192.168.1.0/24` بدون error و بدون نتیجه بود. رفع شد.
2. **اسکن بدون root کرش می‌کرد** — حالا اسکنر خودش می‌ره سراغ تنظیمات امن.
3. **چک گواهی‌ها کاری نمی‌کرد** — چک expiry و self-signed به‌خاطر یه باگ هرگز اجرا نمی‌شد. حالا واقعاً کار می‌کنه.
4. **پیام «ذخیره شد» الکی** — auto-save ادعا می‌کرد فایل نوشته شده در حالی که هیچ فایلی نبود. حالا واقعیت رو می‌گه.
5. **حفره‌ی امنیتی توی report ها** — report HTML می‌تونست محتوای تزریق‌شده اجرا کنه (XSS) و CSV می‌تونست توی Excel فرمول اجرا کنه. هر دو خنثی شدن.

به‌علاوه: fallback مربوط به IPv6، کار کردن `--config`/`--email`/`--slack`، parsing سخت‌گیرانه‌ی خط فرمان، نوشتن اتمی report ها و ۵۴ تا تست خودکار (قبلاً ۲ تا بود).

---

## ۱۳. تگ نسخه

**EN:** Version 4.2.0 is committed and tagged locally as `v4.2.0`. **Nothing was pushed to GitHub** — publishing happens only when you decide.

**FA:** نسخه‌ی ۴.۲.۰ commit شده و به‌صورت local با تگ `v4.2.0` علامت خورده. **هیچ چیزی به GitHub push نشده** — انتشار فقط وقتیه که خودت تصمیم بگیری.
