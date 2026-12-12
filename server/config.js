'use strict';
// Configuration: defaults, load/save, validation.

const fs = require('fs');
const path = require('path');
const { randomToken, clamp, toInt } = require('./util');

const ROOT = path.join(__dirname, '..');
const DATA_DIR = process.env.MINISIEM_DATA_DIR
  ? path.resolve(process.env.MINISIEM_DATA_DIR)
  : path.join(ROOT, 'data');

const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];

function defaults() {
  return {
    version: '3.0.0',
    host: '127.0.0.1',
    port: 8088,
    token: null,
    language: 'ar',
    maxEvents: 200000,
    loadDays: 7,
    retentionDays: 90,
    inboxPollSeconds: 5,
    maxUploadMb: 50,
    sessionIdleMinutes: 30,
    sessionMaxHours: 8,
    lockout: { maxAttempts: 5, windowMinutes: 10, blockMinutes: 15 },
    email: {
      enabled: false,
      host: '',
      port: 587,
      secure: false,
      user: '',
      pass: '',
      from: '',
      to: '',
      minSeverity: 'high'
    },
    webhook: { enabled: false, url: '', minSeverity: 'high' },
    sound: { enabled: true, minSeverity: 'high' },
    notifyBatchSeconds: 30,
    trustedIps: [],
    anomaly: { enabled: true, learningEvents: 20 }
  };
}

function dataPaths() {
  return {
    root: DATA_DIR,
    config: path.join(DATA_DIR, 'config.json'),
    events: path.join(DATA_DIR, 'events'),
    alerts: path.join(DATA_DIR, 'alerts.ndjson'),
    audit: path.join(DATA_DIR, 'audit.ndjson'),
    rules: path.join(DATA_DIR, 'rules.json'),
    baselines: path.join(DATA_DIR, 'baselines.json'),
    risk: path.join(DATA_DIR, 'risk.json'),
    inbox: path.join(DATA_DIR, 'inbox'),
    inboxDone: path.join(DATA_DIR, 'inbox', 'processed'),
    tmp: path.join(DATA_DIR, 'tmp')
  };
}

function ensureDirs() {
  const p = dataPaths();
  for (const dir of [p.root, p.events, p.inbox, p.inboxDone, p.tmp]) {
    fs.mkdirSync(dir, { recursive: true });
  }
  return p;
}

function merge(base, patch) {
  const out = Object.assign({}, base);
  if (!patch || typeof patch !== 'object') return out;
  for (const key of Object.keys(patch)) {
    const val = patch[key];
    if (val && typeof val === 'object' && !Array.isArray(val) && base[key] && typeof base[key] === 'object' && !Array.isArray(base[key])) {
      out[key] = merge(base[key], val);
    } else if (val !== undefined) {
      out[key] = val;
    }
  }
  return out;
}

function sanitize(cfg) {
  const c = merge(defaults(), cfg);
  c.host = String(c.host || '127.0.0.1').trim();
  c.port = clamp(toInt(c.port, 8088), 1, 65535);
  c.language = c.language === 'en' ? 'en' : 'ar';
  c.maxEvents = clamp(toInt(c.maxEvents, 200000), 1000, 5000000);
  c.loadDays = clamp(toInt(c.loadDays, 7), 1, 365);
  c.retentionDays = clamp(toInt(c.retentionDays, 90), 1, 3650);
  c.inboxPollSeconds = clamp(toInt(c.inboxPollSeconds, 5), 1, 3600);
  c.maxUploadMb = clamp(toInt(c.maxUploadMb, 50), 1, 500);
  c.sessionIdleMinutes = clamp(toInt(c.sessionIdleMinutes, 30), 1, 1440);
  c.sessionMaxHours = clamp(toInt(c.sessionMaxHours, 8), 1, 168);
  c.notifyBatchSeconds = clamp(toInt(c.notifyBatchSeconds, 30), 5, 3600);
  c.lockout = {
    maxAttempts: clamp(toInt(c.lockout && c.lockout.maxAttempts, 5), 3, 50),
    windowMinutes: clamp(toInt(c.lockout && c.lockout.windowMinutes, 10), 1, 1440),
    blockMinutes: clamp(toInt(c.lockout && c.lockout.blockMinutes, 15), 1, 1440)
  };
  c.email = c.email || {};
  c.email.port = clamp(toInt(c.email.port, 587), 1, 65535);
  c.email.secure = !!c.email.secure;
  c.email.enabled = !!c.email.enabled;
  if (SEVERITIES.indexOf(c.email.minSeverity) === -1) c.email.minSeverity = 'high';
  c.webhook = c.webhook || {};
  c.webhook.enabled = !!c.webhook.enabled;
  if (SEVERITIES.indexOf(c.webhook.minSeverity) === -1) c.webhook.minSeverity = 'high';
  c.sound = c.sound || {};
  c.sound.enabled = c.sound.enabled !== false;
  if (SEVERITIES.indexOf(c.sound.minSeverity) === -1) c.sound.minSeverity = 'high';
  c.trustedIps = Array.isArray(c.trustedIps) ? c.trustedIps.map(String).slice(0, 500) : [];
  c.anomaly = c.anomaly || {};
  c.anomaly.enabled = c.anomaly.enabled !== false;
  c.anomaly.learningEvents = clamp(toInt(c.anomaly.learningEvents, 20), 1, 5000);
  return c;
}

function load() {
  const p = ensureDirs();
  let raw = {};
  if (fs.existsSync(p.config)) {
    try {
      raw = JSON.parse(fs.readFileSync(p.config, 'utf8'));
    } catch (err) {
      // A corrupt config must not stop the server: keep a copy and start clean.
      try {
        fs.copyFileSync(p.config, p.config + '.broken-' + Date.now());
      } catch (_) { /* ignore */ }
      raw = {};
    }
  }
  const cfg = sanitize(raw);
  if (process.env.MINISIEM_PORT) cfg.port = clamp(toInt(process.env.MINISIEM_PORT, cfg.port), 1, 65535);
  if (process.env.MINISIEM_HOST) cfg.host = String(process.env.MINISIEM_HOST);
  if (!cfg.token || String(cfg.token).length < 24) cfg.token = randomToken(32);
  save(cfg);
  return cfg;
}

function save(cfg) {
  const p = ensureDirs();
  const clean = sanitize(cfg);
  fs.writeFileSync(p.config, JSON.stringify(clean, null, 2), { encoding: 'utf8', mode: 0o600 });
  try {
    fs.chmodSync(p.config, 0o600);
  } catch (_) { /* windows */ }
  return clean;
}

module.exports = { load, save, sanitize, defaults, dataPaths, ensureDirs, SEVERITIES, ROOT, DATA_DIR };
