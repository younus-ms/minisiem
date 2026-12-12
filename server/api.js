'use strict';
// JSON API.

const fs = require('fs');
const path = require('path');
const { toCsv, nowIso, toInt, clamp } = require('./util');
const { validateRule, saveRules, DEFAULT_RULES } = require('./rules');
const { sanitizeFilename } = require('./ingest');
const { dataPaths } = require('./config');

function splitCsv(value) {
  if (!value) return [];
  return String(value)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function filtersFromQuery(q) {
  return {
    q: (q.get('q') || '').trim(),
    from: q.get('from') || null,
    to: q.get('to') || null,
    severity: splitCsv(q.get('severity')),
    outcome: q.get('outcome') || null,
    source: q.get('source') || null,
    format: q.get('format') || null,
    action: q.get('action') || null,
    user: q.get('user') || null,
    src_ip: q.get('src_ip') || null,
    host: q.get('host') || null,
    minSeverity: q.get('minSeverity') || null
  };
}

function eventSummary(evt) {
  return {
    id: evt.id,
    ts: evt.ts,
    severity: evt.severity,
    source: evt.source,
    format: evt.format,
    host: evt.host,
    user: evt.user,
    src_ip: evt.src_ip,
    dest_ip: evt.dest_ip,
    dest_port: evt.dest_port,
    action: evt.action,
    outcome: evt.outcome,
    message: evt.message,
    mitre: evt.mitre,
    tags: evt.tags
  };
}

function pickLang(obj, lang) {
  if (!obj) return '';
  if (typeof obj === 'string') return obj;
  return obj[lang] || obj.en || '';
}

function createApi(deps) {
  const { config, store, alerts, auth, engine, anomaly, notifier, audit, ingestor, log } = deps;
  const paths = dataPaths();
  const clients = new Set();
  let lastInboxScan = null;

  alerts.onNew((alert) => {
    const payload = JSON.stringify({
      id: alert.id,
      ts: alert.ts,
      severity: alert.severity,
      rule_id: alert.rule_id,
      rule_name: alert.rule_name,
      entity: alert.entity,
      count: alert.count
    });
    for (const res of clients) {
      try {
        res.write('event: alert\ndata: ' + payload + '\n\n');
      } catch (_) { /* dropped client */ }
    }
  });

  const heartbeat = setInterval(() => {
    for (const res of clients) {
      try {
        res.write(': ping\n\n');
      } catch (_) { /* ignore */ }
    }
  }, 25000);
  if (heartbeat.unref) heartbeat.unref();

  function json(res, status, obj) {
    const payload = JSON.stringify(obj);
    res.statusCode = status;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Length', Buffer.byteLength(payload));
    res.end(payload);
  }

  function handleIngest(req, res, url, text, opts) {
    const options = opts || {};
    const result = ingestor.ingestBuffer(text, {
      filename: options.filename,
      format: options.format || 'auto',
      sourceHint: options.source || 'api',
      dedupeFile: !!options.dedupeFile
    });
    return json(res, 200, {
      ok: true,
      format: result.format,
      accepted: result.accepted,
      alerts: result.alerts,
      duplicate: !!result.duplicate,
      errors: result.errors.slice(0, 10)
    });
  }

  function handleStream(req, res, ctx) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    res.write(': connected\n\n');
    clients.add(res);
    req.on('close', () => clients.delete(res));
    return true;
  }

  async function handle(req, res, ctx) {
    const { method, pathname, url } = ctx;
    const q = url.searchParams;
    const lang = config.language === 'en' ? 'en' : 'ar';

    // ---- session bootstrap ----
    if (pathname === '/api/bootstrap' && method === 'GET') {
      return json(res, 200, {
        version: config.version,
        lang,
        csrf: ctx.session.csrf,
        sound: config.sound,
        language: config.language,
        counts: {
          events: store.events.length,
          alerts: alerts.counts(),
          rules: engine.rules.length
        },
        server_time: nowIso()
      });
    }

    if (pathname === '/api/logout' && method === 'POST') {
      auth.logout(ctx.session.id);
      res.setHeader('Set-Cookie', 'msid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
      return json(res, 200, { ok: true });
    }

    // ---- read views ----
    if (pathname === '/api/stats' && method === 'GET') {
      const hours = clamp(toInt(q.get('hours'), 24), 1, 24 * 90);
      const stats = store.stats(hours);
      return json(res, 200, {
        stats,
        alerts: alerts.counts(),
        sources: store.sourcesSummary(),
        anomalies: anomaly.summary(),
        totals: { events_in_memory: store.events.length, loaded_at_start: store.loadedCount, max_events: config.maxEvents },
        rules_active: engine.rules.filter((r) => r.enabled).length,
        rules_total: engine.rules.length,
        notification: {
          email: { enabled: config.email.enabled, configured: !!(config.email.host && config.email.to), last: notifier.lastResult.email },
          webhook: { enabled: config.webhook.enabled, configured: !!config.webhook.url, last: notifier.lastResult.webhook }
        },
        uptime_seconds: Math.round(process.uptime())
      });
    }

    if (pathname === '/api/events' && method === 'GET') {
      const filters = filtersFromQuery(q);
      const result = store.query(filters, { limit: q.get('limit') || 100, offset: q.get('offset') || 0, sort: q.get('sort') || 'desc' });
      return json(res, 200, {
        total: result.total,
        limit: result.limit,
        offset: result.offset,
        items: result.items.map(eventSummary)
      });
    }

    const eventMatch = pathname.match(/^\/api\/events\/([^/]+)$/);
    if (eventMatch && method === 'GET') {
      const evt = store.getEvent(eventMatch[1]);
      if (!evt) return json(res, 404, { error: 'not_found' });
      const related = [];
      for (const id of alerts.order) {
        const alert = alerts.get(id);
        if (alert && alert.evidence && alert.evidence.indexOf(evt.id) !== -1) {
          related.push({ id: alert.id, rule_id: alert.rule_id, rule_name: alert.rule_name, severity: alert.severity, status: alert.status, ts: alert.ts });
        }
        if (related.length >= 20) break;
      }
      return json(res, 200, { event: evt, related_alerts: related });
    }

    if (pathname === '/api/alerts' && method === 'GET') {
      const filters = {
        status: splitCsv(q.get('status')),
        severity: splitCsv(q.get('severity')),
        rule_id: q.get('rule_id') || null,
        q: (q.get('q') || '').trim(),
        since: q.get('since') || null,
        limit: q.get('limit') || 100,
        offset: q.get('offset') || 0
      };
      const result = alerts.list(filters);
      return json(res, 200, {
        total: result.total,
        items: result.items.map((a) => ({
          id: a.id,
          ts: a.ts,
          last_ts: a.last_ts,
          rule_id: a.rule_id,
          rule_name: a.rule_name,
          severity: a.severity,
          kind: a.kind,
          entity: a.entity,
          count: a.count,
          mitre: a.mitre,
          status: a.status,
          notes: a.notes.length,
          evidence_count: a.evidence.length
        })),
        counts: alerts.counts()
      });
    }

    const alertMatch = pathname.match(/^\/api\/alerts\/([^/]+)$/);
    if (alertMatch && method === 'GET') {
      const alert = alerts.get(alertMatch[1]);
      if (!alert) return json(res, 404, { error: 'not_found' });
      const evidence = (alert.evidence || [])
        .map((id) => store.getEvent(id))
        .filter(Boolean)
        .map(eventSummary);
      const rule = engine.rules.find((r) => r.id === alert.rule_id) || null;
      return json(res, 200, { alert, evidence, rule });
    }

    if (alertMatch && method === 'POST') {
      const body = ctx.body || {};
      const result = alerts.update(alertMatch[1], { status: body.status, note: body.note }, 'analyst');
      if (!result || result.error) return json(res, 400, { error: (result && result.error) || 'not_found' });
      audit.write('analyst', 'alert_update', JSON.stringify({ id: alertMatch[1], status: body.status || null, note: !!body.note }));
      return json(res, 200, { ok: true, alert: result.alert });
    }

    const entityMatch = pathname.match(/^\/api\/entities\/(user|ip|host)\/(.+)$/);
    if (entityMatch && method === 'GET') {
      const type = entityMatch[1];
      const value = entityMatch[2];
      const summary = store.entitySummary(type, value);
      const related = alerts.list({ limit: 50 }).items.filter((a) => {
        if (!a.entity) return false;
        if (type === 'user') return a.entity.user === value;
        if (type === 'ip') return a.entity.ip === value;
        return a.entity.host === value;
      });
      return json(res, 200, { summary, alerts: related.slice(0, 30) });
    }

    // ---- rules ----
    if (pathname === '/api/rules' && method === 'GET') {
      return json(res, 200, { rules: engine.rules, defaults_count: DEFAULT_RULES.length });
    }

    if (pathname === '/api/rules' && method === 'POST') {
      const body = ctx.body || {};
      if (body.rules && Array.isArray(body.rules)) {
        const errors = [];
        body.rules.forEach((rule, i) => {
          const errs = validateRule(rule);
          if (errs.length) errors.push('#' + (i + 1) + ': ' + errs.join(', '));
        });
        if (errors.length) return json(res, 400, { error: 'invalid_rules', details: errors });
        saveRules(body.rules, paths);
        engine.setRules(body.rules);
        audit.write('analyst', 'rules_import', 'count=' + body.rules.length);
        return json(res, 200, { ok: true, rules: engine.rules });
      }
      const rule = body.rule || body;
      const errs = validateRule(rule);
      if (errs.length) return json(res, 400, { error: 'invalid_rule', details: errs });
      const rules = engine.rules.slice();
      const idx = rules.findIndex((r) => r.id === rule.id);
      if (idx === -1) rules.push(rule);
      else rules[idx] = rule;
      saveRules(rules, paths);
      engine.setRules(rules);
      audit.write('analyst', 'rule_save', rule.id);
      return json(res, 200, { ok: true, rule });
    }

    const ruleToggle = pathname.match(/^\/api\/rules\/([^/]+)\/toggle$/);
    if (ruleToggle && method === 'POST') {
      const rules = engine.rules.map((r) => (r.id === ruleToggle[1] ? Object.assign({}, r, { enabled: !r.enabled }) : r));
      const target = rules.find((r) => r.id === ruleToggle[1]);
      if (!target) return json(res, 404, { error: 'not_found' });
      saveRules(rules, paths);
      engine.setRules(rules);
      audit.write('analyst', 'rule_toggle', ruleToggle[1] + '=' + target.enabled);
      return json(res, 200, { ok: true, rule: target });
    }

    const ruleDelete = pathname.match(/^\/api\/rules\/([^/]+)$/);
    if (ruleDelete && method === 'DELETE') {
      const rules = engine.rules.filter((r) => r.id !== ruleDelete[1]);
      if (rules.length === engine.rules.length) return json(res, 404, { error: 'not_found' });
      saveRules(rules, paths);
      engine.setRules(rules);
      audit.write('analyst', 'rule_delete', ruleDelete[1]);
      return json(res, 200, { ok: true });
    }

    if (pathname === '/api/rules/reset' && method === 'POST') {
      const rules = JSON.parse(JSON.stringify(DEFAULT_RULES));
      saveRules(rules, paths);
      engine.setRules(rules);
      audit.write('analyst', 'rules_reset', 'count=' + rules.length);
      return json(res, 200, { ok: true, rules });
    }

    // ---- settings ----
    if (pathname === '/api/settings' && method === 'GET') {
      const copy = JSON.parse(JSON.stringify(config));
      delete copy.token;
      copy.email.pass = copy.email.pass ? '***' : '';
      copy.paths = { data: paths.root, inbox: paths.inbox, events: paths.events };
      copy.session = { idle_minutes: config.sessionIdleMinutes, max_hours: config.sessionMaxHours, active: auth.activeSessions() };
      return json(res, 200, copy);
    }

    if (pathname === '/api/settings' && method === 'POST') {
      const body = ctx.body || {};
      const patch = {};
      const allowed = ['language', 'sound', 'email', 'webhook', 'notifyBatchSeconds', 'anomaly', 'maxUploadMb', 'retentionDays', 'inboxPollSeconds', 'trustedIps', 'maxEvents'];
      for (const key of allowed) {
        if (body[key] !== undefined) patch[key] = body[key];
      }
      if (patch.email && patch.email.pass === '***') delete patch.email.pass;
      if (patch.language && patch.language !== 'ar' && patch.language !== 'en') delete patch.language;
      const merged = Object.assign({}, config, patch);
      if (patch.email) merged.email = Object.assign({}, config.email, patch.email);
      if (patch.webhook) merged.webhook = Object.assign({}, config.webhook, patch.webhook);
      if (patch.sound) merged.sound = Object.assign({}, config.sound, patch.sound);
      if (patch.anomaly) merged.anomaly = Object.assign({}, config.anomaly, patch.anomaly);
      const saved = require('./config').save(merged);
      Object.assign(config, saved);
      audit.write('analyst', 'settings_update', Object.keys(patch).join(','));
      return json(res, 200, { ok: true, language: config.language, sound: config.sound });
    }

    if (pathname === '/api/settings/test-email' && method === 'POST') {
      const body = ctx.body || {};
      const override = Object.assign({}, body);
      if (override.pass === '***') delete override.pass;
      try {
        await notifier.sendTestEmail(override);
        audit.write('analyst', 'email_test', 'ok');
        return json(res, 200, { ok: true });
      } catch (err) {
        audit.write('analyst', 'email_test', 'failed: ' + err.message);
        return json(res, 200, { ok: false, error: err.message });
      }
    }

    if (pathname === '/api/settings/test-webhook' && method === 'POST') {
      try {
        await notifier.sendTestWebhook(ctx.body || {});
        audit.write('analyst', 'webhook_test', 'ok');
        return json(res, 200, { ok: true });
      } catch (err) {
        audit.write('analyst', 'webhook_test', 'failed: ' + err.message);
        return json(res, 200, { ok: false, error: err.message });
      }
    }

    if (pathname === '/api/settings/rotate-token' && method === 'POST') {
      const token = auth.rotate();
      const saved = require('./config').save(config);
      Object.assign(config, saved);
      audit.write('analyst', 'token_rotated', 'all sessions cleared');
      return json(res, 200, { ok: true, token, note: 'relogin_required' });
    }

    if (pathname === '/api/settings/reset-anomaly' && method === 'POST') {
      anomaly.reset();
      audit.write('analyst', 'anomaly_reset', 'baselines cleared');
      return json(res, 200, { ok: true });
    }

    // ---- ingest / inbox ----
    if (pathname === '/api/inbox' && method === 'GET') {
      let pending = [];
      try {
        pending = fs.readdirSync(paths.inbox, { withFileTypes: true }).filter((e) => e.isFile()).map((e) => e.name);
      } catch (_) { /* ignore */ }
      return json(res, 200, { path: paths.inbox, processed_path: paths.inboxDone, pending, last_scan: lastInboxScan, poll_seconds: config.inboxPollSeconds });
    }

    if (pathname === '/api/inbox/scan' && method === 'POST') {
      const result = ingestor.scanInbox(paths);
      lastInboxScan = { at: nowIso(), result };
      return json(res, 200, { ok: true, result, last_scan: lastInboxScan });
    }

    if (pathname === '/api/demo' && method === 'POST') {
      const { buildDemo } = require('./demo');
      const text = buildDemo(Date.now());
      const result = ingestor.ingestBuffer(text, { filename: 'demo-scenario.jsonl', format: 'jsonl', sourceHint: 'demo' });
      audit.write('analyst', 'demo_load', JSON.stringify({ events: result.accepted, alerts: result.alerts }));
      return json(res, 200, { ok: true, accepted: result.accepted, alerts: result.alerts });
    }

    // ---- audit ----
    if (pathname === '/api/audit' && method === 'GET') {
      return json(res, 200, { entries: audit.recent(toInt(q.get('limit'), 100)) });
    }
    if (pathname === '/api/audit/verify' && method === 'GET') {
      return json(res, 200, audit.verify());
    }

    // ---- exports ----
    if (pathname === '/api/export/events' && method === 'GET') {
      const format = q.get('fmt') === 'csv' ? 'csv' : 'jsonl';
      const filters = filtersFromQuery(q);
      const rows = [];
      for (let i = store.events.length - 1; i >= 0 && rows.length < 200000; i--) {
        const evt = store.events[i];
        if (store.matches(evt, filters)) rows.push(evt);
      }
      audit.write('analyst', 'export_events', JSON.stringify({ format, rows: rows.length }));
      return sendExport(res, 'events', format, rows, lang);
    }

    if (pathname === '/api/export/alerts' && method === 'GET') {
      const format = q.get('fmt') === 'csv' ? 'csv' : 'jsonl';
      const status = splitCsv(q.get('status'));
      const rows = alerts.list({ status, limit: 5000 }).items;
      audit.write('analyst', 'export_alerts', JSON.stringify({ format, rows: rows.length }));
      return sendExport(res, 'alerts', format, rows, lang);
    }

    return json(res, 404, { error: 'not_found' });
  }

  function sendExport(res, kind, format, rows, lang) {
    const stamp = nowIso().replace(/[:.]/g, '-');
    let payload;
    let type;
    if (format === 'csv') {
      if (kind === 'events') {
        payload = toCsv(rows, [
          { label: 'id', key: 'id' },
          { label: 'ts', key: 'ts' },
          { label: 'severity', key: 'severity' },
          { label: 'source', key: 'source' },
          { label: 'format', key: 'format' },
          { label: 'host', key: 'host' },
          { label: 'user', key: 'user' },
          { label: 'src_ip', key: 'src_ip' },
          { label: 'dest_ip', key: 'dest_ip' },
          { label: 'dest_port', key: 'dest_port' },
          { label: 'action', key: 'action' },
          { label: 'outcome', key: 'outcome' },
          { label: 'mitre', get: (r) => (r.mitre || []).join(' ') },
          { label: 'message', key: 'message' },
          { label: 'raw', key: 'raw' }
        ]);
      } else {
        payload = toCsv(rows, [
          { label: 'id', key: 'id' },
          { label: 'ts', key: 'ts' },
          { label: 'last_ts', key: 'last_ts' },
          { label: 'rule_id', key: 'rule_id' },
          { label: 'rule', get: (r) => pickLang(r.rule_name, lang) },
          { label: 'severity', key: 'severity' },
          { label: 'entity_user', get: (r) => (r.entity && r.entity.user) || '' },
          { label: 'entity_ip', get: (r) => (r.entity && r.entity.ip) || '' },
          { label: 'count', key: 'count' },
          { label: 'status', key: 'status' },
          { label: 'mitre', get: (r) => (r.mitre || []).join(' ') },
          { label: 'why', get: (r) => pickLang(r.rule_description, lang) },
          { label: 'notes', get: (r) => (r.notes || []).map((n) => n.ts + ' ' + n.text).join(' | ') }
        ]);
      }
      type = 'text/csv; charset=utf-8';
    } else {
      payload = rows.map((r) => JSON.stringify(r)).join('\n') + (rows.length ? '\n' : '');
      type = 'application/x-ndjson; charset=utf-8';
    }
    res.statusCode = 200;
    res.setHeader('Content-Type', type);
    res.setHeader('Content-Disposition', 'attachment; filename="minisiem-' + kind + '-' + stamp + '.' + (format === 'csv' ? 'csv' : 'jsonl') + '"');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Length', Buffer.byteLength(payload));
    res.end(payload);
    return true;
  }

  return {
    handle,
    handleIngest,
    handleStream,
    close() {
      clearInterval(heartbeat);
      for (const res of clients) {
        try {
          res.end();
        } catch (_) { /* ignore */ }
      }
      clients.clear();
    },
    setLastInboxScan(v) {
      lastInboxScan = v;
    }
  };
}

module.exports = { createApi, eventSummary, pickLang, filtersFromQuery };
