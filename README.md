# MiniSIEM

![screenshot](docs/screenshot.png)

---

## العربية

### ما هو المشروع

منصة تحليل سجلات (Logs) وكشف أحداث أمنية، عربي وإنجليزي: إدخال لوجات من ملفات النظام والشبكة، قواعد كشف، تنبيهات، ولوحة متابعة للـ SOC.

الصورة اللي فوق من التشغيل الفعلي: دخلت بالتوكن اللي السيرفر ولّده، وظهرت لوحة المتابعة على تركيب جديد (مافيش أحداث داخلة لسه، فكل العدادات صفر و 15 من 15 قاعدة شغالة).

### اللي بيعمل

- لوحة متابعة: أحداث 24 ساعة، محاولات فاشلة، تنبيهات مفتوحة، أعلى درجة خطورة، مصادر اللوج، وأكثر المستخدمين و IPs، وتقنيات MITRE، وخريطة نشاط 7 أيام.
- قواعد كشف (15 قاعدة ظاهرة في اللوحة)، وتنبيهات، وسجل تدقيق.
- إدخال لوجات من الواجهة، وقائمة أحداث قابلة للفلترة، وصفحات للتحقيق والتنبيهات والإعدادات.
- توكن دخول بيتولّد تلقائيًا ويتحفظ في `data/config.json` ويُطبع في نافذة السيرفر.
- عربي وإنجليزي مع تبديل من الواجهة.

### التشغيل

المتطلب: Node.js 18 أو أحدث. مافيش `npm install`.

```bash
node server/main.js                  # ثم افتح http://localhost:8099
MINISIEM_PORT=8200 node server/main.js
npm test                             # اختبارات
```

التوكن: موجود في `data/config.json` أو مطبوع في نافذة السيرفر أول تشغيل.

### اللي اتجرّب واللي ما اتجرّبش

اتجرّب هنا في 12 ديسمبر 2026 على Node 22.24 لينكس:

- تشغيل `node server/main.js`، والتوكن اتولّد في `data/config.json`، والدخول بيه، وفتح لوحة المتابعة. الصورة فوق من الجلسة دي.

ما اتجرّبش:

- مافيش لوجات حقيقية من شبكة أو سيرفر في الجلسة دي، فاللوحة فاضية. تحليل الأحداث وقواعد الكشف ما اتجربوش على بيانات فعلية هنا.
- `npm test` ما اتشغّلش في الجلسة دي.
- مافيش إرسال تنبيهات بريد أو webhook حقيقي.
- ما اتجرّبش على موبايل ولا على متصفحات غير Chrome.

### الملفات الجاهزة على Drive

https://drive.google.com/drive/folders/139CnyoNlM_6zGq1GO5Bh4rNHwmikn76G

- `MiniSIEM-v3.zip` نسخة كاملة

---

## English

### What this is

A log analysis and security event detection platform, in Arabic and English: ingest system and network logs, apply detection rules, raise alerts, and watch a SOC dashboard.

The image above is a real run: I signed in with the token the server generated and the dashboard appeared on a fresh install (no events ingested yet, so the counters are zero and 15 of 15 rules are active).

### What works

- A dashboard: events in 24 hours, failed attempts, open alerts, highest severity, log sources, top users and IPs, MITRE techniques, and a seven-day activity map.
- Detection rules (15 shown on the dashboard), alerts, and an audit log.
- Log ingestion from the interface, a filterable event list, and investigation, alerts and settings pages.
- An access token generated on first start, stored in `data/config.json` and printed in the server window.
- Arabic and English with an in-interface switch.

### How to run

Requirement: Node.js 18 or newer. No `npm install`.

```bash
node server/main.js                  # then open http://localhost:8099
MINISIEM_PORT=8200 node server/main.js
npm test                             # tests
```

The token lives in `data/config.json`, or is printed in the server window on first start.

### What was tested and what was not

Tested here on December 12, 2026, on Node 22.24 on Linux:

- Ran `node server/main.js`, the token was generated in `data/config.json`, signed in with it, and opened the dashboard. The image above is that session.

Not tested:

- No real logs from a network or server in this session, so the dashboard is empty. Event analysis and detection rules were not exercised on real data here.
- `npm test` was not run in this session.
- No real email or webhook alerting.
- Not tested on mobile or on browsers other than Chrome.

### Files on Drive

https://drive.google.com/drive/folders/139CnyoNlM_6zGq1GO5Bh4rNHwmikn76G

- `MiniSIEM-v3.zip`: the full build
