'use strict';
// Event store: in-memory index + append-only per-day NDJSON files on disk.

const fs = require('fs');
const path = require('path');
const { dayKey, nowIso, clamp, toInt, sha256 } = require('./util');
const { dataPaths } = require('./config');

const SEV_WEIGHT = { info: 0.5, low: 1, medium: 3, high: 8, critical: 15 };
const SEV_ORDER = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

class Store {
  constructor(config) {
    this.config = config;
    this.paths = dataPaths();
    this.events = [];
    this.byId = new Map();
    this.seq = 0;
    this.streams = new Map();
    this.risk = new Map();
    this.ingested = new Map();
    this.dirtyRisk = false;
    this.startedAt = nowIso();
    this.loadedCount = 0;
  }

  init() {
    fs.mkdirSync(this.paths.events, { recursive: true });
    this.loadIngestedIndex();
    this.loadRisk();
    this.loadRecentEvents();
    this.applyRetention();
    return this;
  }

  // ---------- persistence ----------

  loadIngestedIndex() {
    const file = path.join(this.paths.root, 'ingested.json');
    if (!fs.existsSync(file)) return;
    try {
      const obj = JSON.parse(fs.readFileSync(file, 'utf8'));
      for (const key of Object.keys(obj)) this.ingested.set(key, obj[key]);
    } catch (_) { /* ignore corrupt index */ }
  }

  saveIngestedIndex() {
    const file = path.join(this.paths.root, 'ingested.json');
    const obj = {};
    let count = 0;
    for (const [key, val] of this.ingested) {
      if (count++ > 5000) break;
      obj[key] = val;
    }
    try {
      fs.writeFileSync(file, JSON.stringify(obj), 'utf8');
    } catch (_) { /* ignore */ }
  }

  loadRisk() {
    if (!fs.existsSync(this.paths.risk)) return;
    try {
      const obj = JSON.parse(fs.readFileSync(this.paths.risk, 'utf8'));
      for (const key of Object.keys(obj)) this.risk.set(key, obj[key]);
    } catch (_) { /* ignore */ }
  }

  saveRisk() {
    if (!this.dirtyRisk) return;
    const obj = {};
    for (const [key, val] of this.risk) obj[key] = val;
    try {
      fs.writeFileSync(this.paths.risk, JSON.stringify(obj), 'utf8');
      this.dirtyRisk = false;
    } catch (_) { /* ignore */ }
  }

  loadRecentEvents() {
    const cutoff = Date.now() - this.config.loadDays * 24 * 3600 * 1000;
    let files = [];
    try {
      files = fs.readdirSync(this.paths.events).filter((f) => /^\d{4}-\d{2}-\d{2}\.ndjson$/.test(f)).sort();
    } catch (_) {
      return;
    }
    const recent = files.filter((f) => new Date(f.slice(0, 10) + 'T23:59:59Z').getTime() >= cutoff);
    const all = [];
    for (const file of recent) {
      const full = path.join(this.paths.events, file);
      let text = '';
      try {
        text = fs.readFileSync(full, 'utf8');
      } catch (_) {
        continue;
      }
      for (const line of text.split('\n')) {
        if (!line.trim()) continue;
        try {
          const evt = JSON.parse(line);
          if (evt && evt.id && evt.ts) all.push(evt);
        } catch (_) { /* skip corrupt line */ }
      }
    }
    all.sort((a, b) => (a.ts < b.ts ? -1 : a.ts > b.ts ? 1 : 0));
    const trimmed = all.slice(-this.config.maxEvents);
    for (const evt of trimmed) this.pushEvent(evt, { persist: false, risk: false });
    this.loadedCount = trimmed.length;
  }

  applyRetention() {
    const cutoff = Date.now() - this.config.retentionDays * 24 * 3600 * 1000;
    let files = [];
    try {
      files = fs.readdirSync(this.paths.events);
    } catch (_) {
      return;
    }
    for (const file of files) {
      const m = file.match(/^(\d{4}-\d{2}-\d{2})\.ndjson$/);
      if (!m) continue;
      if (new Date(m[1] + 'T23:59:59Z').getTime() < cutoff) {
        try {
          fs.unlinkSync(path.join(this.paths.events, file));
        } catch (_) { /* ignore */ }
      }
    }
  }

  streamFor(day) {
    let stream = this.streams.get(day);
    if (stream) return stream;
    const file = path.join(this.paths.events, day + '.ndjson');
    stream = fs.createWriteStream(file, { flags: 'a', encoding: 'utf8' });
    stream.on('error', () => { /* keep the server alive; memory copy remains */ });
    this.streams.set(day, stream);
    return stream;
  }

  async flush() {
    const streams = Array.from(this.streams.values());
    this.streams.clear();
    await Promise.all(
      streams.map(
        (s) =>
          new Promise((resolve) => {
            s.end(() => resolve());
          })
      )
    );
    this.saveRisk();
    this.saveIngestedIndex();
  }

  // ---------- writes ----------

  nextId() {
    this.seq += 1;
    return 'evt-' + this.seq;
  }

  pushEvent(evt, opts) {
    const options = opts || {};
    if (!evt.id) evt.id = this.nextId();
    else {
      const n = parseInt(String(evt.id).replace(/^evt-/, ''), 10);
      if (Number.isFinite(n) && n > this.seq) this.seq = n;
    }
    this.events.push(evt);
    this.byId.set(evt.id, evt);
    if (options.risk !== false) this.applyRisk(evt);
    return evt;
  }

  addEvents(events) {
    const added = [];
    for (const evt of events) {
      evt.id = this.nextId();
      evt.received_at = evt.received_at || nowIso();
      this.events.push(evt);
      this.byId.set(evt.id, evt);
      this.applyRisk(evt);
      const day = dayKey(evt.ts);
      try {
        this.streamFor(day).write(JSON.stringify(evt) + '\n');
      } catch (_) { /* memory copy still serves the UI */ }
      added.push(evt);
    }
    if (this.events.length > this.config.maxEvents) {
      const overflow = this.events.length - this.config.maxEvents;
      const removed = this.events.splice(0, overflow);
      for (const evt of removed) this.byId.delete(evt.id);
    }
    return added;
  }

  // ---------- risk ----------

  riskKey(type, value) {
    return type + ':' + String(value);
  }

  effectiveScore(entry) {
    if (!entry) return 0;
    const hours = Math.max(0, (Date.now() - new Date(entry.updated).getTime()) / 3600000);
    const decayed = entry.raw * Math.pow(0.5, hours / 24);
    return Math.round(clamp(decayed, 0, 100));
  }

  bumpRisk(type, value, weight) {
    if (!value) return;
    const key = this.riskKey(type, value);
    const entry = this.risk.get(key) || { raw: 0, events: 0, alerts: 0, updated: nowIso(), last_seen: null };
    const current = entry.raw * Math.pow(0.5, Math.max(0, (Date.now() - new Date(entry.updated).getTime()) / 3600000) / 24);
    entry.raw = clamp(current + weight, 0, 200);
    entry.updated = nowIso();
    entry.last_seen = nowIso();
    this.risk.set(key, entry);
    this.dirtyRisk = true;
  }

  applyRisk(evt) {
    const weight = SEV_WEIGHT[evt.severity] || 1;
    const bump = (type, value) => {
      if (!value) return;
      const key = this.riskKey(type, value);
      const entry = this.risk.get(key) || { raw: 0, events: 0, alerts: 0, updated: nowIso(), last_seen: null };
      const current = entry.raw * Math.pow(0.5, Math.max(0, (Date.now() - new Date(entry.updated).getTime()) / 3600000) / 24);
      entry.raw = clamp(current + weight, 0, 200);
      entry.events = (entry.events || 0) + 1;
      entry.updated = nowIso();
      entry.last_seen = evt.ts;
      this.risk.set(key, entry);
    };
    bump('user', evt.user);
    bump('ip', evt.src_ip);
    bump('host', evt.host);
    this.dirtyRisk = true;
  }

  registerAlert(alert) {
    const targets = [
      ['user', alert.entity && alert.entity.user],
      ['ip', alert.entity && alert.entity.ip],
      ['host', alert.entity && alert.entity.host]
    ];
    for (const [type, value] of targets) {
      if (!value) continue;
      const key = this.riskKey(type, value);
      const entry = this.risk.get(key) || { raw: 0, events: 0, alerts: 0, updated: nowIso(), last_seen: null };
      entry.alerts = (entry.alerts || 0) + 1;
      entry.raw = clamp(entry.raw + 10, 0, 200);
      entry.updated = nowIso();
      this.risk.set(key, entry);
    }
    this.dirtyRisk = true;
  }

  topEntities(limit, type) {
    const out = [];
    for (const [key, entry] of this.risk) {
      const idx = key.indexOf(':');
      const kind = key.slice(0, idx);
      if (type && kind !== type) continue;
      out.push({
        type: kind,
        value: key.slice(idx + 1),
        score: this.effectiveScore(entry),
        events: entry.events || 0,
        alerts: entry.alerts || 0,
        last_seen: entry.last_seen
      });
    }
    out.sort((a, b) => b.score - a.score || b.events - a.events);
    return out.slice(0, limit || 10);
  }

  riskFor(type, value) {
    const entry = this.risk.get(this.riskKey(type, value));
    return { score: this.effectiveScore(entry), events: (entry && entry.events) || 0, alerts: (entry && entry.alerts) || 0 };
  }

  // ---------- reads ----------

  getEvent(id) {
    return this.byId.get(id) || null;
  }

  matches(evt, f) {
    if (f.from && evt.ts < f.from) return false;
    if (f.to && evt.ts > f.to) return false;
    if (f.severity && f.severity.length && f.severity.indexOf(evt.severity) === -1) return false;
    if (f.outcome && evt.outcome !== f.outcome) return false;
    if (f.source && evt.source !== f.source) return false;
    if (f.format && evt.format !== f.format) return false;
    if (f.action && evt.action !== f.action) return false;
    if (f.user && String(evt.user || '').toLowerCase() !== f.user.toLowerCase()) return false;
    if (f.src_ip && evt.src_ip !== f.src_ip) return false;
    if (f.host && String(evt.host || '').toLowerCase() !== f.host.toLowerCase()) return false;
    if (f.minSeverity && SEV_ORDER[evt.severity] < SEV_ORDER[f.minSeverity]) return false;
    if (f.ids && f.ids.length) {
      if (f.ids.indexOf(evt.id) === -1) return false;
    }
    if (f.q) {
      const needle = f.q.toLowerCase();
      const hay = [evt.message, evt.raw, evt.user, evt.src_ip, evt.host, evt.action, evt.source, evt.dest_ip].join(' ').toLowerCase();
      if (hay.indexOf(needle) === -1) return false;
    }
    return true;
  }

  query(filter, opts) {
    const f = filter || {};
    const options = opts || {};
    const limit = clamp(toInt(options.limit, 100), 1, 5000);
    const offset = clamp(toInt(options.offset, 0), 0, 10_000_000);
    const newestFirst = options.sort !== 'asc';
    const items = [];
    let total = 0;

    const scan = (evt) => {
      if (!this.matches(evt, f)) return;
      total++;
      if (newestFirst) {
        if (total > offset && items.length < limit) items.push(evt);
      } else {
        if (total > offset && items.length < limit) items.push(evt);
      }
    };

    if (newestFirst) {
      for (let i = this.events.length - 1; i >= 0; i--) scan(this.events[i]);
    } else {
      for (let i = 0; i < this.events.length; i++) scan(this.events[i]);
    }
    return { items, total, limit, offset };
  }

  countSince(iso, predicate) {
    let n = 0;
    for (let i = this.events.length - 1; i >= 0; i--) {
      const evt = this.events[i];
      if (evt.ts < iso) break;
      if (!predicate || predicate(evt)) n++;
    }
    return n;
  }

  stats(hours) {
    const span = clamp(toInt(hours, 24), 1, 24 * 90);
    const now = Date.now();
    const fromMs = now - span * 3600 * 1000;
    const fromIso = new Date(fromMs).toISOString();
    const bucketMs = span <= 6 ? 5 * 60 * 1000 : span <= 48 ? 15 * 60 * 1000 : 24 * 3600 * 1000;
    const buckets = Math.ceil((span * 3600 * 1000) / bucketMs);
    const series = [];
    for (let i = 0; i < buckets; i++) {
      series.push({ t: new Date(fromMs + i * bucketMs).toISOString(), events: 0, failures: 0, critical: 0 });
    }
    const bySeverity = { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
    const byOutcome = { success: 0, failure: 0, unknown: 0 };
    const ips = new Map();
    const users = new Map();
    const sources = new Map();
    const actions = new Map();
    const mitre = new Map();
    const heat = Array.from({ length: 7 }, () => new Array(24).fill(0));
    let total = 0;
    let failures = 0;

    const heatFrom = now - 7 * 24 * 3600 * 1000;

    for (let i = this.events.length - 1; i >= 0; i--) {
      const evt = this.events[i];
      if (evt.ts < fromIso) break;
      const t = new Date(evt.ts).getTime();
      total++;
      bySeverity[evt.severity] = (bySeverity[evt.severity] || 0) + 1;
      byOutcome[evt.outcome] = (byOutcome[evt.outcome] || 0) + 1;
      if (evt.outcome === 'failure') failures++;
      const idx = Math.floor((t - fromMs) / bucketMs);
      if (idx >= 0 && idx < series.length) {
        series[idx].events++;
        if (evt.outcome === 'failure') series[idx].failures++;
        if (evt.severity === 'critical') series[idx].critical++;
      }
      if (evt.src_ip) ips.set(evt.src_ip, (ips.get(evt.src_ip) || 0) + 1);
      if (evt.user) users.set(evt.user, (users.get(evt.user) || 0) + 1);
      sources.set(evt.source, (sources.get(evt.source) || 0) + 1);
      actions.set(evt.action, (actions.get(evt.action) || 0) + 1);
      for (const m of evt.mitre || []) mitre.set(m, (mitre.get(m) || 0) + 1);
      if (t >= heatFrom) {
        const d = new Date(evt.ts);
        const dayIdx = Math.min(6, Math.floor((t - heatFrom) / (24 * 3600 * 1000)));
        heat[dayIdx][d.getUTCHours()]++;
      }
    }

    const top = (map, n) =>
      Array.from(map.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, n || 5)
        .map(([value, count]) => ({ value, count }));

    return {
      range_hours: span,
      total,
      failures,
      series,
      bySeverity,
      byOutcome,
      topIps: top(ips, 5),
      topUsers: top(users, 5),
      topSources: top(sources, 6),
      topActions: top(actions, 6),
      mitre: top(mitre, 8),
      heatmap: heat,
      riskiest: this.topEntities(8)
    };
  }

  entitySummary(type, value) {
    const field = type === 'ip' ? 'src_ip' : type;
    const events = [];
    for (let i = this.events.length - 1; i >= 0 && events.length < 500; i--) {
      const evt = this.events[i];
      if (String(evt[field] || '') === String(value)) events.push(evt);
    }
    const ipSet = new Set();
    const userSet = new Set();
    const actionSet = new Set();
    const hourHist = new Array(24).fill(0);
    let failures = 0;
    for (const evt of events) {
      if (evt.src_ip) ipSet.add(evt.src_ip);
      if (evt.user) userSet.add(evt.user);
      if (evt.action) actionSet.add(evt.action);
      hourHist[new Date(evt.ts).getUTCHours()]++;
      if (evt.outcome === 'failure') failures++;
    }
    return {
      type,
      value,
      risk: this.riskFor(type === 'ip' ? 'ip' : type, value),
      events: events.slice(0, 200),
      totals: { events: events.length, failures, ips: ipSet.size, users: userSet.size },
      distinctIps: Array.from(ipSet).slice(0, 50),
      distinctUsers: Array.from(userSet).slice(0, 50),
      actions: Array.from(actionSet).slice(0, 50),
      hours: hourHist,
      first_seen: events.length ? events[events.length - 1].ts : null,
      last_seen: events.length ? events[0].ts : null
    };
  }

  sourcesSummary() {
    const map = new Map();
    for (let i = this.events.length - 1; i >= 0; i--) {
      const evt = this.events[i];
      const key = evt.source + '|' + evt.format;
      const entry = map.get(key) || { source: evt.source, format: evt.format, count: 0, last: null };
      entry.count++;
      if (!entry.last) entry.last = evt.ts;
      map.set(key, entry);
    }
    return Array.from(map.values()).sort((a, b) => b.count - a.count);
  }

  hasIngestedFile(hash) {
    return this.ingested.has(hash);
  }

  markIngestedFile(hash, info) {
    this.ingested.set(hash, info);
    this.dirtyRisk = true;
  }

  fileHash(buffer) {
    return sha256(buffer);
  }
}

module.exports = { Store, SEV_WEIGHT, SEV_ORDER };
