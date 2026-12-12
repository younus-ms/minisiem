'use strict';
// Email (SMTP) and webhook notifications, batched so a burst of alerts sends
// one message instead of fifty. SMTP is implemented directly on net/tls, so
// the project keeps zero external dependencies.

const net = require('net');
const tls = require('tls');
const os = require('os');
const http = require('http');
const https = require('https');
const { URL } = require('url');
const { t } = require('./i18n');
const { nowIso } = require('./util');

const SEV_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

function b64(str) {
  return Buffer.from(String(str), 'utf8').toString('base64');
}

function encodeHeader(str) {
  const s = String(str || '');
  if (/^[\x20-\x7e]*$/.test(s)) return s;
  return '=?UTF-8?B?' + b64(s) + '?=';
}

function wrap76(b64str) {
  return b64str.replace(/(.{76})/g, '$1\r\n');
}

// Minimal SMTP conversation: greeting, EHLO, optional STARTTLS, AUTH, DATA.
class SmtpSession {
  constructor(socket, timeoutMs) {
    this.socket = socket;
    this.buffer = '';
    this.pending = [];
    this.closed = false;
    this.timeoutMs = timeoutMs || 15000;
    socket.setEncoding('utf8');
    socket.on('data', (chunk) => this.onData(chunk));
    socket.on('error', (err) => this.fail(err));
    socket.on('close', () => {
      this.closed = true;
      if (this.pending.length) this.fail(new Error('connection closed'));
    });
    socket.setTimeout(this.timeoutMs, () => this.fail(new Error('SMTP timeout')));
  }

  onData(chunk) {
    this.buffer += chunk;
    const lines = this.buffer.split('\r\n');
    this.buffer = lines.pop();
    for (const line of lines) {
      this.lines = this.lines || [];
      this.lines.push(line);
      if (/^\d{3} /.test(line)) {
        const text = this.lines.join('\n');
        this.lines = [];
        const waiter = this.pending.shift();
        if (waiter) waiter.resolve(text);
      }
    }
  }

  fail(err) {
    const waiters = this.pending;
    this.pending = [];
    for (const w of waiters) w.reject(err);
    try {
      this.socket.destroy();
    } catch (_) { /* ignore */ }
  }

  read() {
    if (this.closed && !this.buffer) return Promise.reject(new Error('connection closed'));
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('SMTP timeout')), this.timeoutMs);
      this.pending.push({
        resolve: (v) => {
          clearTimeout(timer);
          resolve(v);
        },
        reject: (e) => {
          clearTimeout(timer);
          reject(e);
        }
      });
    });
  }

  async command(cmd, expect) {
    if (cmd) this.socket.write(cmd + '\r\n');
    const resp = await this.read();
    const code = parseInt(resp.slice(0, 3), 10);
    if (expect && code !== expect) {
      throw new Error('SMTP ' + code + ': ' + resp.split('\n').slice(-1)[0]);
    }
    return { code, resp };
  }
}

function connectSocket(cfg) {
  return new Promise((resolve, reject) => {
    const socket = cfg.secure
      ? tls.connect({ host: cfg.host, port: cfg.port, servername: cfg.host, rejectUnauthorized: cfg.rejectUnauthorized !== false })
      : net.connect({ host: cfg.host, port: cfg.port });
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error('connect timeout'));
    }, 15000);
    socket.once(cfg.secure ? 'secureConnect' : 'connect', () => {
      clearTimeout(timer);
      resolve(socket);
    });
    socket.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

function upgradeToTls(socket, host) {
  return new Promise((resolve, reject) => {
    const secure = tls.connect({ socket, servername: host, rejectUnauthorized: true }, () => resolve(secure));
    secure.once('error', reject);
  });
}

async function sendMail(cfg, mail) {
  if (!cfg || !cfg.host) throw new Error('SMTP host is empty');
  const from = cfg.from || cfg.user;
  if (!from) throw new Error('SMTP from address is empty');
  const recipients = String(cfg.to || '')
    .split(/[,;\s]+/)
    .filter(Boolean);
  if (!recipients.length) throw new Error('SMTP recipient list is empty');

  const socket = await connectSocket(cfg);
  const session = new SmtpSession(socket, 20000);
  const greeting = await session.read();
  if (parseInt(greeting.slice(0, 3), 10) !== 220) throw new Error('SMTP greeting: ' + greeting);

  const ehlo = await session.command('EHLO ' + (os.hostname() || 'minisiem'), 250);
  let caps = ehlo.resp.toUpperCase();

  if (!cfg.secure && caps.indexOf('STARTTLS') !== -1) {
    await session.command('STARTTLS', 220);
    const secure = await upgradeToTls(socket, cfg.host);
    const upgraded = new SmtpSession(secure, 20000);
    const hello = await upgraded.command('EHLO ' + (os.hostname() || 'minisiem'), 250);
    caps = hello.resp.toUpperCase();
    return finish(upgraded, cfg, mail, from, recipients, caps);
  }
  return finish(session, cfg, mail, from, recipients, caps);
}

async function finish(session, cfg, mail, from, recipients, caps) {
  if (cfg.user) {
    if (String(caps || '').indexOf('AUTH') !== -1) {
      // Try LOGIN first, then PLAIN.
      try {
        await session.command('AUTH LOGIN', 334);
        await session.command(b64(cfg.user), 334);
        await session.command(b64(cfg.pass || ''), 235);
      } catch (err) {
        await session.command('AUTH PLAIN ' + b64('\0' + cfg.user + '\0' + (cfg.pass || '')), 235);
      }
    }
  }
  await session.command('MAIL FROM:<' + from + '>', 250);
  for (const rcpt of recipients) {
    await session.command('RCPT TO:<' + rcpt + '>', 250);
  }
  await session.command('DATA', 354);

  const headers = [
    'From: ' + encodeHeader(mail.fromName || 'MiniSIEM') + ' <' + from + '>',
    'To: ' + recipients.join(', '),
    'Subject: ' + encodeHeader(mail.subject),
    'Date: ' + new Date().toUTCString(),
    'Message-ID: <' + Date.now() + '.' + Math.random().toString(36).slice(2) + '@minisiem>',
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=UTF-8',
    'Content-Transfer-Encoding: base64',
    'X-Mailer: MiniSIEM'
  ].join('\r\n');
  const body = wrap76(b64(mail.text || ''));
  const payload = headers + '\r\n\r\n' + body + '\r\n.\r\n';
  session.socket.write(payload);
  const done = await session.read();
  const code = parseInt(done.slice(0, 3), 10);
  if (code !== 250) throw new Error('SMTP DATA rejected: ' + done);
  try {
    await session.command('QUIT', 221);
  } catch (_) { /* the message is already accepted */ }
  try {
    session.socket.end();
  } catch (_) { /* ignore */ }
  return { ok: true };
}

async function sendWebhook(cfg, payload) {
  if (!cfg || !cfg.url) throw new Error('webhook URL is empty');
  let target;
  try {
    target = new URL(cfg.url);
  } catch (_) {
    throw new Error('webhook URL is not valid');
  }
  if (target.protocol !== 'http:' && target.protocol !== 'https:') throw new Error('webhook must be http or https');
  const body = JSON.stringify(payload);
  const lib = target.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const req = lib.request(
      {
        method: 'POST',
        hostname: target.hostname,
        port: target.port || (target.protocol === 'https:' ? 443 : 80),
        path: target.pathname + target.search,
        headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), 'User-Agent': 'MiniSIEM/3' },
        timeout: 10000
      },
      (res) => {
        res.resume();
        if (res.statusCode >= 200 && res.statusCode < 300) resolve({ ok: true, status: res.statusCode });
        else reject(new Error('webhook HTTP ' + res.statusCode));
      }
    );
    req.on('timeout', () => req.destroy(new Error('webhook timeout')));
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

function buildEmailBody(lang, alerts) {
  const s = t(lang);
  const lines = [s.mailIntro, ''];
  for (const alert of alerts) {
    const name = alert.rule_name && (alert.rule_name[lang] || alert.rule_name.en) ? alert.rule_name[lang] || alert.rule_name.en : alert.rule_id;
    const entity = [alert.entity && alert.entity.user && 'user=' + alert.entity.user, alert.entity && alert.entity.ip && 'ip=' + alert.entity.ip, alert.entity && alert.entity.host && 'host=' + alert.entity.host]
      .filter(Boolean)
      .join(' ');
    const why = alert.rule_description && (alert.rule_description[lang] || alert.rule_description.en);
    lines.push('- [' + s.severity[alert.severity] + '] ' + name + (entity ? ' (' + entity + ')' : ''));
    lines.push('  ' + s.fieldTime + ': ' + alert.last_ts);
    if (alert.count > 1) lines.push('  ' + s.fieldCount + ': ' + alert.count);
    if (alert.mitre && alert.mitre.length) lines.push('  MITRE: ' + alert.mitre.join(', '));
    if (why) lines.push('  ' + s.fieldWhy + ': ' + why);
    lines.push('');
  }
  lines.push(s.mailFooter);
  return lines.join('\n');
}

class Notifier {
  constructor(opts) {
    this.config = opts.config;
    this.alerts = opts.alerts;
    this.log = opts.log || function () {};
    this.timer = null;
    this.running = false;
    this.lastResult = { email: null, webhook: null };
  }

  start() {
    if (this.timer) return;
    const seconds = Math.max(5, this.config.notifyBatchSeconds || 30);
    this.timer = setInterval(() => {
      this.tick().catch((err) => this.log('notify error: ' + err.message));
    }, seconds * 1000);
    if (this.timer.unref) this.timer.unref();
  }

  stop() {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  pending(channel) {
    const out = [];
    const cfg = channel === 'email' ? this.config.email : this.config.webhook;
    const min = SEV_RANK[cfg.minSeverity] || 3;
    for (const id of this.alerts.order) {
      const alert = this.alerts.get(id);
      if (!alert) continue;
      if (channel === 'email' ? alert.notified_email : alert.notified_webhook) continue;
      if ((SEV_RANK[alert.severity] || 0) < min) continue;
      out.push(alert);
    }
    return out;
  }

  async tick() {
    if (this.running) return;
    this.running = true;
    try {
      const lang = this.config.language === 'en' ? 'en' : 'ar';
      if (this.config.email.enabled && this.config.email.host) {
        const pending = this.pending('email');
        if (pending.length) {
          const s = t(lang);
          const critical = pending.filter((a) => a.severity === 'critical').length;
          try {
            await sendMail(this.config.email, {
              subject: s.mailSubject(pending.length, critical),
              text: buildEmailBody(lang, pending)
            });
            for (const a of pending) {
              a.notified_email = true;
              a.notified = true;
            }
            this.alerts.persist(pending[pending.length - 1]);
            this.lastResult.email = { ok: true, at: nowIso(), count: pending.length };
            this.log('email sent: ' + pending.length + ' alert(s)');
          } catch (err) {
            this.lastResult.email = { ok: false, at: nowIso(), error: err.message };
            this.log('email failed: ' + err.message);
            // Mark as attempted so a broken SMTP server does not loop forever.
            for (const a of pending) a.notified_email = true;
          }
        }
      }
      if (this.config.webhook.enabled && this.config.webhook.url) {
        const pending = this.pending('webhook');
        if (pending.length) {
          const payload = {
            tool: 'MiniSIEM',
            sent_at: nowIso(),
            count: pending.length,
            alerts: pending.slice(0, 50).map((a) => ({
              id: a.id,
              rule_id: a.rule_id,
              rule: a.rule_name,
              severity: a.severity,
              entity: a.entity,
              count: a.count,
              mitre: a.mitre,
              last_ts: a.last_ts,
              why: a.rule_description
            }))
          };
          try {
            await sendWebhook(this.config.webhook, payload);
            for (const a of pending) {
              a.notified_webhook = true;
              a.notified = true;
            }
            this.alerts.persist(pending[pending.length - 1]);
            this.lastResult.webhook = { ok: true, at: nowIso(), count: pending.length };
            this.log('webhook sent: ' + pending.length + ' alert(s)');
          } catch (err) {
            this.lastResult.webhook = { ok: false, at: nowIso(), error: err.message };
            this.log('webhook failed: ' + err.message);
            for (const a of pending) a.notified_webhook = true;
          }
        }
      }
    } finally {
      this.running = false;
    }
  }

  async sendTestEmail(override) {
    const cfg = Object.assign({}, this.config.email, override || {});
    const lang = this.config.language === 'en' ? 'en' : 'ar';
    const s = t(lang);
    return sendMail(cfg, { subject: s.testSubject, text: s.testBody });
  }

  async sendTestWebhook(override) {
    const cfg = Object.assign({}, this.config.webhook, override || {});
    return sendWebhook(cfg, { tool: 'MiniSIEM', test: true, sent_at: nowIso(), message: t(this.config.language).webhookTest });
  }
}

module.exports = { Notifier, sendMail, sendWebhook, buildEmailBody };
