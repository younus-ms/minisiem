'use strict';
// Alerts: dedupe, status workflow, analyst notes, append-only persistence.

const fs = require('fs');
const { randomId, nowIso, clamp, toInt } = require('./util');
const { dataPaths } = require('./config');

const STATUSES = ['open', 'investigating', 'closed', 'false_positive'];

class AlertManager {
  constructor(config, store) {
    this.config = config;
    this.store = store;
    this.paths = dataPaths();
    this.alerts = new Map();
    this.order = []; // ids, oldest first
    this.listeners = new Set();
    this.dedupeIndex = new Map(); // key -> alert id
    this.load();
  }

  load() {
    if (!fs.existsSync(this.paths.alerts)) return;
    let text = '';
    try {
      text = fs.readFileSync(this.paths.alerts, 'utf8');
    } catch (_) {
      return;
    }
    for (const line of text.split('\n')) {
      if (!line.trim()) continue;
      try {
        const rec = JSON.parse(line);
        if (!rec.id) continue;
        const existing = this.alerts.get(rec.id);
        this.alerts.set(rec.id, Object.assign(existing || {}, rec));
        if (!existing) this.order.push(rec.id);
      } catch (_) { /* skip corrupt line */ }
    }
    // Rebuild dedupe index from the newest record per key.
    for (const id of this.order) {
      const alert = this.alerts.get(id);
      if (!alert) continue;
      if (alert.status === 'open' || alert.status === 'investigating') {
        this.dedupeIndex.set(alert.dedupe_key, id);
      }
    }
    if (this.order.length > 20000) {
      const drop = this.order.splice(0, this.order.length - 20000);
      for (const id of drop) this.alerts.delete(id);
    }
  }

  persist(alert) {
    try {
      fs.appendFileSync(this.paths.alerts, JSON.stringify(alert) + '\n', 'utf8');
    } catch (_) { /* keep serving from memory */ }
  }

  entityKey(entity) {
    if (!entity) return 'global';
    return [entity.user || '', entity.ip || '', entity.host || '', entity.label || ''].join('|');
  }

  create(raw) {
    const key = raw.rule_id + '|' + this.entityKey(raw.entity);
    const nowIsoStr = nowIso();
    const existingId = this.dedupeIndex.get(key);
    const existing = existingId ? this.alerts.get(existingId) : null;

    if (existing) {
      if (raw.kind === 'pattern' || raw.kind === 'anomaly') existing.count = (existing.count || 1) + 1;
      else existing.count = Math.max(existing.count || 1, raw.count || 1);
      existing.last_ts = raw.ts;
      existing.severity = higherSeverity(existing.severity, raw.severity);
      const merged = new Set((existing.evidence || []).concat(raw.evidence || []));
      existing.evidence = Array.from(merged).slice(-50);
      existing.details = Object.assign({}, existing.details, raw.details || {});
      existing.updated_at = nowIsoStr;
      this.persist(existing);
      return { alert: existing, isNew: false };
    }

    const alert = {
      id: randomId('alt'),
      ts: raw.ts,
      last_ts: raw.ts,
      created_at: nowIsoStr,
      updated_at: nowIsoStr,
      rule_id: raw.rule_id,
      rule_name: raw.rule_name,
      rule_description: raw.rule_description,
      kind: raw.kind,
      severity: raw.severity,
      mitre: raw.mitre || [],
      entity: raw.entity || {},
      count: raw.count || 1,
      evidence: (raw.evidence || []).slice(-50),
      details: raw.details || {},
      status: 'open',
      notes: [],
      notified: false,
      dedupe_key: key
    };
    this.alerts.set(alert.id, alert);
    this.order.push(alert.id);
    this.dedupeIndex.set(key, alert.id);
    this.persist(alert);
    if (this.store) this.store.registerAlert(alert);
    for (const fn of this.listeners) {
      try {
        fn(alert);
      } catch (_) { /* ignore listener errors */ }
    }
    return { alert, isNew: true };
  }

  onNew(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  get(id) {
    return this.alerts.get(id) || null;
  }

  update(id, patch, actor) {
    const alert = this.alerts.get(id);
    if (!alert) return null;
    if (patch.status) {
      if (STATUSES.indexOf(patch.status) === -1) return { error: 'invalid status' };
      alert.status = patch.status;
      if (patch.status === 'closed' || patch.status === 'false_positive') {
        if (alert.dedupe_key && this.dedupeIndex.get(alert.dedupe_key) === id) this.dedupeIndex.delete(alert.dedupe_key);
      }
    }
    if (patch.note && String(patch.note).trim()) {
      alert.notes.push({ ts: nowIso(), actor: actor || 'analyst', text: String(patch.note).trim().slice(0, 4000) });
    }
    alert.updated_at = nowIso();
    this.persist(alert);
    return { alert };
  }

  markNotified(ids) {
    for (const id of ids) {
      const alert = this.alerts.get(id);
      if (!alert) continue;
      alert.notified = true;
      this.persist(alert);
    }
  }

  list(filter) {
    const f = filter || {};
    const limit = clamp(toInt(f.limit, 100), 1, 1000);
    const offset = clamp(toInt(f.offset, 0), 0, 1e7);
    const items = [];
    let total = 0;
    for (let i = this.order.length - 1; i >= 0; i--) {
      const alert = this.alerts.get(this.order[i]);
      if (!alert) continue;
      if (f.status && f.status.length && f.status.indexOf(alert.status) === -1) continue;
      if (f.severity && f.severity.length && f.severity.indexOf(alert.severity) === -1) continue;
      if (f.rule_id && alert.rule_id !== f.rule_id) continue;
      if (f.since && alert.last_ts < f.since) continue;
      if (f.q) {
        const needle = f.q.toLowerCase();
        const hay = JSON.stringify([alert.rule_name, alert.entity, alert.notes, alert.evidence]).toLowerCase();
        if (hay.indexOf(needle) === -1) continue;
      }
      total++;
      if (total > offset && items.length < limit) items.push(alert);
    }
    return { items, total };
  }

  counts() {
    const byStatus = { open: 0, investigating: 0, closed: 0, false_positive: 0 };
    const openBySeverity = { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
    const byRule = new Map();
    for (const id of this.order) {
      const alert = this.alerts.get(id);
      if (!alert) continue;
      byStatus[alert.status] = (byStatus[alert.status] || 0) + 1;
      if (alert.status === 'open' || alert.status === 'investigating') {
        openBySeverity[alert.severity] = (openBySeverity[alert.severity] || 0) + 1;
        byRule.set(alert.rule_id, (byRule.get(alert.rule_id) || 0) + 1);
      }
    }
    return {
      byStatus,
      openBySeverity,
      openTotal: byStatus.open + byStatus.investigating,
      topRules: Array.from(byRule.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, 6)
        .map(([rule_id, count]) => ({ rule_id, count }))
    };
  }

  pendingNotification(minSeverityRank, rankFn) {
    const out = [];
    for (const id of this.order) {
      const alert = this.alerts.get(id);
      if (!alert || alert.notified) continue;
      if (rankFn(alert.severity) >= minSeverityRank) out.push(alert);
    }
    return out;
  }
}

const SEV_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

function higherSeverity(a, b) {
  return SEV_RANK[b] > SEV_RANK[a] ? b : a;
}

module.exports = { AlertManager, STATUSES, SEV_RANK };
