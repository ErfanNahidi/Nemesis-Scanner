# Nemesis Scanner — تغییرات نسخه ۴.۲.۱ (به زبان ساده)

**نسخه:** 4.2.1 · **نویسنده:** Erfan Nahidi © 2026

---

## ۱. باگ مهم اسکن: چرا بعضی هدف‌ها «Unreachable» نشان داده می‌شدند

**EN:** The scanner was launching Nmap without appending the target in some async paths. Nmap then scanned nothing and reported "no responsive host", so even localhost looked unreachable. Fixed: the target is always part of the Nmap command now, without duplicating it when already present.

**FA:** اسکنر توی بعضی مسیرهای async، Nmap رو بدون target اجرا می‌کرد. نتیجه این بود که Nmap هیچ چیزی اسکن نمی‌کرد و «no responsive host» برمی‌گردوند؛ حتی localhost هم unreachable به نظر می‌رسید. رفع شد: حالا target همیشه توی دستور Nmap هست، بدون اینکه اگه از قبل وجود داشت تکرار بشه.

---

## ۲. پارسر DNS روی پکت خراب کرش می‌کرد

**EN:** A malformed DNS response could crash the parser with an IndexError. Every offset is now bounds-checked; 2,000 fuzzed packets parse without an exception. This also makes DNS-based web intelligence safe against hostile or broken resolvers.

**FA:** یه پاسخ DNS خراب می‌تونست پارسر رو با IndexError کرش کنه. حالا همه‌ی offset ها bounds-check می‌شن؛ ۲۰۰۰ پکت fuzz شده بدون exception پارس شدن. این کار امنیت وب‌intelligence در برابر resolver های خراب یا مخرب رو هم تضمین می‌کنه.

---

## ۳. هشدار الکی Zone Transfer (AXFR) حذف شد

**EN:** Any reply larger than 14 bytes was treated as a successful zone transfer. A short DNS error reply is not a zone dump. Now only a response with the right transaction ID, NOERROR, and actual answer records (or a genuinely large transfer) is reported as AXFR exposure.

**FA:** قبلاً هر پاسخ بزرگ‌تر از ۱۴ بایت به‌عنوان zone transfer موفق حساب می‌شد. در حالی که یه پاسخ خطای کوتاه DNS اصلاً zone dump نیست. حالا فقط پاسخی که transaction ID درست، NOERROR و رکوردهای answer واقعی (یا یه transfer واقعاً بزرگ) داشته باشه به‌عنوان AXFR گزارش می‌شه.

---

## ۴. CPE 2.2 بالاخره پارس می‌شه

**EN:** The CPE parser accepted only the modern `cpe:2.3:` form and mis-indexed the legacy `cpe:2.2:` spelling. Both the official `cpe:/a:vendor:product:version` URI and the `cpe:2.2:` variant are parsed correctly now.

**FA:** پارسر CPE فقط فرمت مدرن `cpe:2.3:` رو قبول می‌کرد و ایندکس‌های فرمت قدیمی `cpe:2.2:` هم اشتباه بود. حالا هم URI رسمی `cpe:/a:vendor:product:version` و هم فرمت `cpe:2.2:` درست پارس می‌شن.

---

## ۵. ماژول‌ها (Attack Surface) هیچ‌وقت پر نمی‌شدند

**EN:** Module classification compared string ports from Nmap XML against integer port lists, so it never matched. Ports are normalized to integers; the "Attack Surface Modules" section is populated again.

**FA:** طبقه‌بندی ماژول‌ها پورت‌های رشته‌ای XML nmap رو با لیست‌های عددی مقایسه می‌کرد و برای همین هیچ‌وقت ماچ نمی‌شد. حالا پورت‌ها به عدد نرمال می‌شن و بخش «Attack Surface Modules» دوباره پر می‌شه.

---

## ۶. حفاظت SSRF در ریدایرکت‌های وب

**EN:** A public website could redirect the scanner to a private/loopback/link-local address (for example a cloud metadata endpoint). Redirects now stop when they would escalate from a public host to a private network, and embedded credentials in redirect URLs are rejected.

**FA:** یه سایت عمومی می‌تونست اسکنر رو به یه آدرس private/loopback/link-local (مثلاً endpoint متادیتای کلود) ریدایرکت کنه. حالا ریدایرکت‌هایی که از هاست عمومی به شبکه‌ی خصوصی escalate می‌کنن متوقف می‌شن و credential داخل URL ریدایرکت هم رد می‌شه.

---

## ۷. IPv6 و WHOIS

**EN:** IPv6 literals now produce valid bracketed URLs (`https://[::1]`), and WHOIS queries strip CR/LF so user-controlled values cannot inject extra protocol commands.

**FA:** آدرس‌های IPv6 حالا URL معتبر براکت‌دار می‌سازن (`https://[::1]`) و query های WHOIS کاراکتر CR/LF رو حذف می‌کنن تا مقدارهای کنترل‌شده توسط کاربر نتونن دستور پروتکل اضافه تزریق کنن.

---

## ۸. فایل‌های حساس خصوصی و اتمیک

**EN:** Scan history and schedules were written world-readable (0644), and schedules used a fixed temp path that could collide. Both are now written via a unique temp file with 0600 permissions and an atomic replace.

**FA:** تاریخچه‌ی اسکن و schedule ها با دسترسی world-readable (0644) نوشته می‌شدن و schedule از یه مسیر temp ثابت استفاده می‌کرد که احتمال تداخل داشت. حالا هر دو با فایل temp یکتا، دسترسی 0600 و جایگزینی اتمیک نوشته می‌شن.

---

## ۹. نشت سوکت و پایداری اسکن

**EN:** FTP, HTTP, TLS and SNMP probes closed sockets only on the success path, leaking file descriptors when a probe failed early. All probe helpers now use context managers or try/finally so failed probes never leak resources or abort unrelated checks.

**FA:** probe های FTP، HTTP، TLS و SNMP سوکت‌ها رو فقط در مسیر موفق می‌بستن و وقتی probe زود شکست می‌خورد file descriptor نشت می‌کرد. حالا همه‌ی این helper ها از context manager یا try/finally استفاده می‌کنن تا probe شکست‌خورده هیچ منبعی نشت نده و چک‌های دیگه رو متوقف نکنه.

---

## ۱۰. گزارش‌ها و بررسی گزارش‌های قدیمی

**EN:** Reviewing a saved report written by an older version could crash on a missing `severity` field. Legacy findings now get conservative defaults (Unknown severity, Potentially Vulnerable) with an explicit note that product/version evidence was not revalidated. Console, email, and Slack output also tolerate missing sections and surface scan-completion notes.

**FA:** بررسی یه report ذخیره‌شده از نسخه‌ی قدیمی روی فیلد `severity` گمشده کرش می‌کرد. حالا finding های قدیمی پیش‌فرض محافظه‌کارانه می‌گیرن (severity نامعلوم، Potentially Vulnerable) همراه با یادداشت صریح که شاهد product/version دوباره اعتبارسنجی نشده. خروجی console، email و Slack هم بخش‌های گمشده رو تحمل می‌کنن و یادداشت‌های تکمیل اسکن رو نشون می‌دن.

---

## ۱۱. کارایی وب‌intelligence

**EN:** DNS record enumeration and sensitive-path probing were fully sequential. They now run in small bounded thread pools (order preserved), which removes the worst-case multi-minute stalls without changing probe behavior.

**FA:** شمارش رکوردهای DNS و probe مسیرهای حساس کاملاً ترتیبی بودن. حالا توی استخر thread کوچک و محدود اجرا می‌شن (با حفظ ترتیب) که بدترین حالت تأخیر چند دقیقه‌ای رو حذف می‌کنه بدون تغییر رفتار probe.

---

## ۱۲. تطبیق CVE مبتنی بر شواهد (تثبیت‌شده)

**EN:** The detection pipeline keeps the evidence-based model: a CVE is reported as confirmed only when the CVE configuration names the detected vendor/product, the detected version falls inside an affected range, and no explicit non-vulnerable CPE excludes it. KEV/EPSS are properties of the CVE record, never proof that the target is vulnerable. Deduplication keeps one finding per CVE across ports while preserving port evidence.

**FA:** پایپ‌لاین تشخیص همون مدل مبتنی بر شواهد رو حفظ می‌کنه: یه CVE فقط وقتی confirmed گزارش می‌شه که configuration خود CVE، vendor/product تشخیص‌داده‌شده رو نام ببره، نسخه در بازه‌ی آسیب‌پذیر باشه و هیچ CPE غیرآسیب‌پذیر صریحی ردش نکنه. KEV/EPSS ویژگی رکورد CVE هستن، نه شاهد آسیب‌پذیری هدف. تکردئوپ برای هر CVE یک finding نگه می‌داره و شاهد پورت‌ها رو حفظ می‌کنه.

---

## ۱۳. تست‌ها

**EN:** 99 automated tests (was 54), including regression suites for the real-world dnsmasq/SigRed/lighttpd cases, DNS parser fuzzing, AXFR behavior, CPE 2.2 parsing, IPv6 normalization, private/atomic settings files, and legacy report review.

**FA:** ۹۹ تست خودکار (قبلاً ۵۴)، شامل suite های regression برای موارد واقعی dnsmasq/SigRed/lighttpd، fuzz پارسر DNS، رفتار AXFR، پارس CPE 2.2، نرمال‌سازی IPv6، فایل‌های تنظیمات خصوصی/اتمیک و بررسی report های قدیمی.

---

## ۱۴. تگ نسخه

**EN:** Version 4.2.1 is committed and tagged locally as `v4.2.1`. **Nothing is pushed to GitHub** — publishing happens only when you decide.

**FA:** نسخه‌ی ۴.۲.۱ commit شده و به‌صورت local با تگ `v4.2.1` علامت خورده. **هیچ چیزی به GitHub push نشده** — انتشار فقط وقتیه که خودت تصمیم بگیری.
