<div dir="rtl">

# MiniSIEM

</div>

# MiniSIEM

> **تحليل سجلات وكشف أحداث أمنية بقواعد قابلة للتعديل.**
>
> Log analysis and security event detection with editable rules.

<div dir="rtl">

## عن المشروع

منصة تحليل سجلات عربي/إنجليزي: تدخل لوجات النظام والشبكة، قواعد كشف مبنية على MITRE، تنبيهات، ولوحة متابعة للـSOC. موجّهة لمختبرات التدريب وفرق الأمن الصغيرة اللي عايزة تشوف الهجمات على بيانات حقيقية أو سيناريو تجريبي، من غير اشتراك أو بنية تحتية كبيرة.

</div>

## About

A bilingual log analysis platform: ingest system and network logs, run MITRE-tagged detection rules, get alerts, and watch a SOC dashboard. Made for training labs and small security teams that want to see attacks on real data or a demo scenario without a subscription or heavy infrastructure.

<div dir="rtl">

## لقطات من التطبيق

</div>

<table>
<tr><td align="center"><img src="docs/screenshots/01-login.png" width="440" alt="Token sign-in"><br><sub>صفحة الدخول بالتوكن · Token sign-in</sub></td><td align="center"><img src="docs/screenshots/02-dashboard.png" width="440" alt="SOC dashboard"><br><sub>لوحة SOC · SOC dashboard</sub></td></tr>
<tr><td align="center"><img src="docs/screenshots/03-ingest.png" width="440" alt="Log ingest"><br><sub>إدخال اللوجات · Log ingest</sub></td><td align="center"><img src="docs/screenshots/04-alerts.png" width="440" alt="Alerts"><br><sub>التنبيهات · Alerts</sub></td></tr>
<tr><td align="center"><img src="docs/screenshots/05-rules.png" width="440" alt="Rules"><br><sub>القواعد · Rules</sub></td><td align="center"><img src="docs/screenshots/06-mobile.png" width="440" alt="Mobile view"><br><sub>على الموبايل · Mobile view</sub></td></tr>
</table>

<div dir="rtl">

## المزايا

- إدخال لوجات من ملفات ولوحات
- ١٥ قاعدة كشف جاهزة موسومة بتقنيات MITRE
- سيناريو تجريبي بضغطة لتوليد هجوم وهمي
- تنبيهات ولوحة SOC بعدادات حية
- تعديل القواعد من الواجهة
- توكن دخول ومحاولات محدودة

</div>

## Features

- Log ingest from files and the UI
- 15 built-in detection rules tagged with MITRE techniques
- One-click demo scenario that generates a fake attack
- Alerts and a live SOC dashboard
- Rules editable from the UI
- Token sign-in with rate limiting

<div dir="rtl">

## التشغيل

</div>

```bash
node server/main.js      # port and token from data/config.json
# or: MINISIEM_PORT=8099 node server/main.js
```

<div dir="rtl">

السيرفر بيطبع توكن الدخول في التيرمنال، وتلصقه في صفحة الدخول.

</div>

The server prints the sign-in token in the terminal; paste it on the login page.

## Tech stack

Node.js, HTML/CSS/JavaScript, JSON/file storage

---

<div dir="rtl">

الملفات التنفيذية الجاهزة (APK / HTML مبني / ZIP) تُطلب من صاحب المشروع.

</div>
