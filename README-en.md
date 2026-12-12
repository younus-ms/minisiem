# MiniSIEM v3 — SOC log analysis (English quick guide)

Local log analysis for a SOC team: ingest, normalise, detect, alert, dashboard, export. Arabic and English UI with a configurable default language. Node.js only, no external packages, no internet needed.

The full manual is in `README-ar.md`. This file is the short English version.

## Run

1. Node.js 18+.
2. Windows: double-click `start.bat`. Linux/macOS: `./start.sh`.
3. Open http://127.0.0.1:8088 and paste the token printed in the server window.
4. Ingest → **Load a demo scenario** to see the rules and dashboard working.

Tests: `node test/run-tests.js` (53 tests).

## Ingest

- Upload a file, or drop files in `data/inbox` (scanned every 5 s), or `POST /api/ingest` with `X-API-Key: <token>`.
- Formats detected automatically: JSONL, JSON array, CSV/TSV (any delimiter), syslog RFC3164/RFC5424, CEF, `key=value` text, plain text.
- Field aliases cover the usual names (`user/username/account`, `src_ip/ip/client_ip`, `action/event/operation`, `outcome/result/status`, `severity/level`, `message/msg`).
- The original line is always kept next to the parsed fields.

## Detection

15 built-in rules, editable as JSON in the UI, each tagged with MITRE techniques: brute force per user and per IP, password spraying, success after failures, card guessing, off-hours admin, privilege change, bulk export, malware, port scan, firewall deny burst, encoded PowerShell, large outbound transfer, account lockout, off-hours export.

Rule kinds: `threshold` (N matching events in a window, optionally counting distinct values), `pattern` (one event), `sequence` (N failures then a success).

Seven behavioural detectors learn a per-user baseline (first 20 events) and flag: new IP on login, first sensitive action, unusual hour, failure spike, volume jump, dormant account returning, one IP across 8+ accounts.

## Alerts

Status workflow (open / investigating / closed / false positive), analyst notes, evidence events, dedupe with a count. Sound alerts (siren for critical, beep otherwise; one click enables audio), batched SMTP email, and a Slack/Teams webhook. All configured on the Settings page.

## Security

Localhost only by default, single strong token with constant-time compare and lockout, HttpOnly + SameSite=Strict session cookie, per-session CSRF token, Origin check on writes, strict CSP with no inline scripts, path traversal guards, upload size limit, CSV formula-injection guard, and a tamper-evident audit log with a hash chain (verify button).

Not covered: HTTPS (put a TLS proxy in front), multiple user roles, a network syslog listener (ingest is file / folder / API).

## Tested vs not tested

Tested: 53 automated tests (all parsers, normalisation, every rule kind, anomaly learning, store persistence, alerts, auth and lockout, full HTTP API including CSRF/Origin/path traversal, CSV and JSONL export, SMTP against a local fake server, webhook against a local server, audit hash chain) plus a headless Chrome pass over 8 screens in both languages and at mobile width.

Not tested: a real Windows machine, a real email provider, the sound heard by a human, very large volumes, HTTPS, multi-user roles.
