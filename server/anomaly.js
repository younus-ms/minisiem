'use strict';
// Behavioural anomaly detection: learns a baseline per user, then flags the
// seven behaviours that do not fit it.

const fs = require('fs');
const { nowIso } = require('./util');
const { SENSITIVE_ACTIONS } = require('./normalize');
const { dataPaths } = require('./config');

const ANOMALY_RULES = {
  anom_new_ip: {
    name: { en: 'Login from a new IP for this user', ar: 'دخول من IP جديد للمستخدم' },
    severity: 'medium',
    mitre: ['T1078']
  },
  anom_first_sensitive: {
    name: { en: 'First sensitive action for this user', ar: 'أول عملية حساسة للمستخدم' },
    severity: 'medium',
    mitre: ['T1078']
  },
  anom_unusual_hour: {
    name: { en: 'Activity at an hour this user never uses', ar: 'نشاط في ساعة المستخدم عمره ما استخدمها' },
    severity: 'low',
    mitre: ['T1078']
  },
  anom_failure_spike: {
    name: { en: 'Failures far above this user baseline', ar: 'فشل أعلى بكتير من معدل المستخدم' },
    severity: 'high',
    mitre: ['T1110']
  },
  anom_volume_jump: {
    name: { en: 'Sudden jump in activity volume', ar: 'قفزة مفاجئة في حجم النشاط' },
    severity: 'medium',
    mitre: ['T1078']
  },
  anom_dormant_return: {
    name: { en: 'Dormant account became active again', ar: 'حساب نايم رجع اشتغل' },
    severity: 'low',
    mitre: ['T1078']
  },
  anom_shared_ip: {
    name: { en: 'One IP used by many accounts', ar: 'IP واحد على حسابات كتير' },
    severity: 'high',
    mitre: ['T1078', 'T1110.003']
  }
};

const DORMANT_MS = 14 * 24 * 3600 * 1000;
const SHARED_IP_USERS = 8;
const SHARED_IP_WINDOW_MS = 24 * 3600 * 1000;

class AnomalyEngine {
  constructor(config, onAlert) {
    this.config = config;
    this.paths = dataPaths();
    this.onAlert = onAlert || function () {};
    this.users = new Map();
    this.ipUsers = new Map(); // ip -> Map(user -> lastTs)
    this.lastFired = new Map();
    this.dirty = false;
    this.load();
  }

  load() {
    if (!fs.existsSync(this.paths.baselines)) return;
    try {
      const obj = JSON.parse(fs.readFileSync(this.paths.baselines, 'utf8'));
      for (const user of Object.keys(obj.users || {})) this.users.set(user, obj.users[user]);
      for (const ip of Object.keys(obj.ipUsers || {})) {
        const m = new Map();
        for (const u of Object.keys(obj.ipUsers[ip])) m.set(u, obj.ipUsers[ip][u]);
        this.ipUsers.set(ip, m);
      }
    } catch (_) { /* ignore corrupt baseline */ }
  }

  save() {
    if (!this.dirty) return;
    const users = {};
    for (const [k, v] of this.users) users[k] = v;
    const ipUsers = {};
    for (const [ip, m] of this.ipUsers) {
      const o = {};
      for (const [u, ts] of m) o[u] = ts;
      ipUsers[ip] = o;
    }
    try {
      fs.writeFileSync(this.paths.baselines, JSON.stringify({ saved_at: nowIso(), users, ipUsers }), 'utf8');
      this.dirty = false;
    } catch (_) { /* ignore */ }
  }

  baselineFor(user) {
    let b = this.users.get(user);
    if (!b) {
      b = {
        count: 0,
        first: null,
        last: null,
        hours: new Array(24).fill(0),
        ips: {},
        actions: {},
        failures: 0,
        recent: []
      };
      this.users.set(user, b);
    }
    if (!Array.isArray(b.hours) || b.hours.length !== 24) b.hours = new Array(24).fill(0);
    if (!b.ips) b.ips = {};
    if (!b.actions) b.actions = {};
    if (!Array.isArray(b.recent)) b.recent = [];
    return b;
  }

  cooled(id, key, nowMs, ms) {
    const k = id + '|' + key;
    const last = this.lastFired.get(k) || 0;
    if (nowMs - last < ms) return false;
    this.lastFired.set(k, nowMs);
    return true;
  }

  fire(id, evt, count, evidence, entity, extra) {
    const meta = ANOMALY_RULES[id];
    this.onAlert({
      rule_id: id,
      rule_name: meta.name,
      rule_description: {
        en: 'Learned baseline: this event does not match how this user normally behaves.',
        ar: 'خط الأساس المتعلَّم: الحدث ده مش زي سلوك المستخدم المعتاد.'
      },
      severity: meta.severity,
      mitre: meta.mitre,
      kind: 'anomaly',
      entity,
      count: count || 1,
      evidence: evidence || [evt.id],
      ts: evt.ts,
      details: extra || {}
    });
  }

  process(evt) {
    if (!this.config.anomaly || this.config.anomaly.enabled === false) return;
    const nowMs = new Date(evt.ts).getTime() || Date.now();
    const learningTarget = (this.config.anomaly && this.config.anomaly.learningEvents) || 20;
    const hour = new Date(evt.ts).getHours();

    if (evt.user) {
      const b = this.baselineFor(evt.user);
      const learning = b.count < learningTarget;
      const previousLast = b.last ? new Date(b.last).getTime() : null;
      const entity = { user: evt.user, ip: evt.src_ip || null, host: evt.host || null };

      if (!learning) {
        // 1. New IP on a successful login.
        if (evt.action === 'login' && evt.outcome === 'success' && evt.src_ip && !b.ips[evt.src_ip]) {
          if (this.cooled('anom_new_ip', evt.user + '|' + evt.src_ip, nowMs, 6 * 3600 * 1000)) {
            this.fire('anom_new_ip', evt, 1, [evt.id], entity, { ip: evt.src_ip, known_ips: Object.keys(b.ips).length });
          }
        }
        // 2. First sensitive action.
        if (SENSITIVE_ACTIONS.indexOf(evt.action) !== -1 && !b.actions[evt.action]) {
          if (this.cooled('anom_first_sensitive', evt.user + '|' + evt.action, nowMs, 12 * 3600 * 1000)) {
            this.fire('anom_first_sensitive', evt, 1, [evt.id], entity, { action: evt.action });
          }
        }
        // 3. Unusual hour for a login or a sensitive action.
        if ((evt.action === 'login' || SENSITIVE_ACTIONS.indexOf(evt.action) !== -1) && b.hours[hour] === 0) {
          if (this.cooled('anom_unusual_hour', evt.user + '|' + hour, nowMs, 12 * 3600 * 1000)) {
            this.fire('anom_unusual_hour', evt, 1, [evt.id], entity, { hour });
          }
        }
        // 6. Dormant account came back.
        if (previousLast && nowMs - previousLast > DORMANT_MS) {
          if (this.cooled('anom_dormant_return', evt.user, nowMs, 24 * 3600 * 1000)) {
            const days = Math.round((nowMs - previousLast) / 86400000);
            this.fire('anom_dormant_return', evt, 1, [evt.id], entity, { days });
          }
        }
      }

      // 4 + 5 use rolling windows and need a baseline rate.
      const spanHours = b.first ? Math.max(0.5, (nowMs - new Date(b.first).getTime()) / 3600000) : 0;
      if (!learning && spanHours > 0) {
        const last10 = b.recent.filter((t) => nowMs - t <= 10 * 60 * 1000);
        const failRatePerHour = b.failures / spanHours;
        const expectedFails10 = (failRatePerHour * 10) / 60;
        if (evt.outcome === 'failure') {
          const fails10 = b.recentFailures ? b.recentFailures.filter((t) => nowMs - t <= 10 * 60 * 1000).length + 1 : 1;
          if (fails10 >= Math.max(3, expectedFails10 * 3) && this.cooled('anom_failure_spike', evt.user, nowMs, 30 * 60 * 1000)) {
            this.fire('anom_failure_spike', evt, fails10, [evt.id], entity, { failures_10m: fails10, baseline_per_10m: Math.round(expectedFails10 * 10) / 10 });
          }
        }
        const expected5 = (b.count / spanHours) * (5 / 60);
        if (last10.length + 1 >= Math.max(20, expected5 * 5) && this.cooled('anom_volume_jump', evt.user, nowMs, 30 * 60 * 1000)) {
          this.fire('anom_volume_jump', evt, last10.length + 1, [evt.id], entity, { events_10m: last10.length + 1, baseline_per_10m: Math.round(expected5 * 2 * 10) / 10 });
        }
      }

      // Update the baseline after the checks.
      b.count += 1;
      b.first = b.first || evt.ts;
      b.last = evt.ts;
      b.hours[hour] += 1;
      if (evt.src_ip) b.ips[evt.src_ip] = evt.ts;
      b.actions[evt.action] = (b.actions[evt.action] || 0) + 1;
      if (evt.outcome === 'failure') {
        b.failures += 1;
        b.recentFailures = (b.recentFailures || []).concat([nowMs]).filter((t) => nowMs - t <= 60 * 60 * 1000);
      }
      b.recent.push(nowMs);
      if (b.recent.length > 300) b.recent = b.recent.slice(-300);
      this.dirty = true;
    }

    // 7. One IP on many accounts (global, per IP).
    if (evt.src_ip && evt.user) {
      const m = this.ipUsers.get(evt.src_ip) || new Map();
      m.set(evt.user, nowMs);
      for (const [u, ts] of m) {
        if (nowMs - ts > SHARED_IP_WINDOW_MS) m.delete(u);
      }
      this.ipUsers.set(evt.src_ip, m);
      this.dirty = true;
      if (m.size >= SHARED_IP_USERS && this.cooled('anom_shared_ip', evt.src_ip, nowMs, 6 * 3600 * 1000)) {
        this.fire('anom_shared_ip', evt, m.size, [evt.id], { ip: evt.src_ip, user: evt.user }, { accounts: m.size });
      }
    }
  }

  summary() {
    const users = [];
    for (const [user, b] of this.users) {
      users.push({
        user,
        events: b.count,
        first: b.first,
        last: b.last,
        ips: Object.keys(b.ips || {}).length,
        actions: Object.keys(b.actions || {}).length,
        learning: b.count < ((this.config.anomaly && this.config.anomaly.learningEvents) || 20)
      });
    }
    users.sort((a, b) => b.events - a.events);
    return { users: users.slice(0, 200), tracked: this.users.size, ips: this.ipUsers.size };
  }

  reset() {
    this.users.clear();
    this.ipUsers.clear();
    this.lastFired.clear();
    this.dirty = true;
    this.save();
  }
}

module.exports = { AnomalyEngine, ANOMALY_RULES };
