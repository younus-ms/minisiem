'use strict';
// Test suite: node test/run-tests.js
// Covers parsers, normalisation, rules, anomalies, store, alerts, auth,
// the HTTP API, exports, SMTP, webhooks and the audit hash chain.

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const net = require('net');
const http = require('http');

const DATA = '/tmp/minisiem-test-data';
const PORT = 8094;
process.env.MINISIEM_DATA_DIR = DATA;
process.env.MINISIEM_PORT = String(PORT);

const ROOT = path.join(__dirname, '..');
const results = [];
let current = null;

function test(name, fn) {
  results.push({ name, fn });
}

async function run() {
  let pass = 0;
  let fail = 0;
  const failures = [];
  for (const item of results) {
    try {
      await item.fn();
      pass++;
      console.log('  ok   ' + item.name);
    } catch (err) {
      fail++;
      failures.push({ name: item.name, err });
      console.log('  FAIL ' + item.name + ' — ' + err.message);
    }
  }
  console.log('\n' + pass + ' passed, ' + fail + ' failed, ' + results.length + ' total');
  if (fail) {
    console.log('\nFailures:');
    for (const f of failures) console.log(' - ' + f.name + '\n   ' + (f.err.stack || f.err.message).split('\n').slice(0, 4).join('\n   '));
  }
  return fail === 0;
}

// ---------------------------------------------------------------- fixtures

const { parseTimestamp, parseBuffer, detectFormat } = require(ROOT + '/server/parsers');
const { normalizeEvent, normalizeSeverity, normalizeAction, normalizeOutcome } = require(ROOT + '/server/normalize');
const { RuleEngine, DEFAULT_RULES, validateRule } = require(ROOT + '/server/rules');
const { AnomalyEngine } = require(ROOT + '/server/anomaly');
const { AlertManager } = require(ROOT + '/server/alerts');
const { AuditLog } = require(ROOT + '/server/audit');
const { Auth } = require(ROOT + '/server/auth');
const { Store } = require(ROOT + '/server/store');
const configModule = require(ROOT + '/server/config');
const { sendMail, sendWebhook, Notifier } = require(ROOT + '/server/notify');

function evt(overrides) {
  const base = {
    ts: new Date().toISOString(),
    received_at: new Date().toISOString(),
    source: 'test',
    host: 'h1',
    user: 'u1',
    src_ip: '10.1.1.1',
    dest_ip: null,
    dest_port: null,
    action: 'login',
    outcome: 'failure',
    severity: 'low',
    message: 'test',
    mitre: [],
    tags: [],
    bytes: null,
    url: null,
    session: null,
    hour: new Date().getHours(),
    format: 'jsonl',
    raw: '{}',
    fields: {},
    id: null
  };
  return Object.assign(base, overrides);
}

function freshStore(config) {
  const dir = DATA;
  fs.rmSync(dir, { recursive: true, force: true });
  configModule.ensureDirs();
  return new Store(config).init();
}

// ---------------------------------------------------------------- parsers

test('timestamp: ISO, offset, epoch, syslog, slash formats', () => {
  assert.strictEqual(parseTimestamp('2026-12-11T20:00:00Z'), '2026-12-11T20:00:00.000Z');
  assert.strictEqual(parseTimestamp('2026-12-11 20:00:00'), '2026-12-11T20:00:00.000Z');
  assert.strictEqual(parseTimestamp('2026-12-11T22:00:00+02:00'), '2026-12-11T20:00:00.000Z');
  assert.strictEqual(parseTimestamp(1765483200), '2025-12-11T20:00:00.000Z');
  assert.strictEqual(parseTimestamp('1765483200000'), '2025-12-11T20:00:00.000Z');
  assert.ok(parseTimestamp('Dec 11 20:00:00').endsWith('Z'));
  assert.strictEqual(parseTimestamp('2026/12/11 20:00:00'), '2026-12-11T20:00:00.000Z');
  assert.strictEqual(parseTimestamp('not a date'), null);
});

test('format detection: jsonl, csv, syslog, cef, text', () => {
  assert.strictEqual(detectFormat('{"a":1}\n{"a":2}'), 'jsonl');
  assert.strictEqual(detectFormat('[{"a":1}]'), 'jsonl');
  assert.strictEqual(detectFormat('ts,user,action\n2026-01-01,a,b\n2026-01-02,c,d'), 'csv');
  assert.strictEqual(detectFormat('<38>Dec 11 20:00:00 host app: hi'), 'syslog');
  assert.strictEqual(detectFormat('CEF:0|V|P|1|100|name|5|src=1.2.3.4'), 'cef');
  assert.strictEqual(detectFormat('ts=2026-01-01 user=bob action=login'), 'text');
});

test('CSV: quoted commas, semicolon delimiter, empty cells', () => {
  const parsed = parseBuffer('ts,user,message\n2026-01-01T00:00:00Z,bob,"hello, world"\n2026-01-01T00:01:00Z,,"second ""quoted"" value"', {});
  assert.strictEqual(parsed.format, 'csv');
  assert.strictEqual(parsed.records.length, 2);
  assert.strictEqual(parsed.records[0].fields.message, 'hello, world');
  assert.strictEqual(parsed.records[1].fields.message, 'second "quoted" value');

  const semi = parseBuffer('ts;user;action\n2026-01-01T00:00:00Z;bob;login\n2026-01-01T00:00:01Z;bob;login', {});
  assert.strictEqual(semi.format, 'csv');
  assert.strictEqual(semi.records.length, 2);
  assert.strictEqual(semi.records[0].fields.user, 'bob');
});

test('syslog: PRI severity and RFC3164 fields', () => {
  const parsed = parseBuffer('<38>Dec 11 20:00:00 srv sshd[123]: Failed password for root from 203.0.113.7 port 5000 ssh2', {});
  assert.strictEqual(parsed.format, 'syslog');
  const rec = parsed.records[0];
  assert.strictEqual(rec.fields.host, 'srv');
  assert.strictEqual(rec.fields.app, 'sshd');
  assert.strictEqual(rec.fields.severity, 'low'); // PRI 38 -> sev 6
  const critical = parseBuffer('<34>Dec 11 20:00:00 srv app: disk failure', {}).records[0];
  assert.strictEqual(critical.fields.severity, 'critical'); // PRI 34 -> sev 2
});

test('syslog: RFC5424 with structured data', () => {
  const parsed = parseBuffer('<165>1 2026-12-11T20:00:00.000Z host app 8710 ID47 [exampleSDID@32473 iut="3"] An event', {});
  const rec = parsed.records[0];
  assert.strictEqual(rec.fields.host, 'host');
  assert.strictEqual(rec.fields.app, 'app');
  assert.strictEqual(rec.fields.message, 'An event');
  assert.strictEqual(rec.ts, '2026-12-11T20:00:00.000Z');
});

test('CEF: header fields and extension keys', () => {
  const rec = parseBuffer('CEF:0|Acme|FW|1.0|1001|Blocked connection|7|src=10.0.0.5 dst=10.0.0.9 dpt=445 msg=blocked', {}).records[0];
  assert.strictEqual(rec.fields.src, '10.0.0.5');
  assert.strictEqual(rec.fields.dpt, '445');
  assert.strictEqual(rec.fields.message, 'Blocked connection');
});

test('text: key=value pairs and plain sentences', () => {
  const kv = parseBuffer('ts=2026-12-11T20:00:00Z user=bob action=login outcome=failure msg="Wrong PIN" src_ip=10.0.0.44', {}).records[0];
  assert.strictEqual(kv.fields.user, 'bob');
  assert.strictEqual(kv.fields.src_ip, '10.0.0.44');
  const plain = parseBuffer('Failed login for alice from 192.168.1.9', {}).records[0];
  assert.strictEqual(plain.fields.src_ip, '192.168.1.9');
});

// ------------------------------------------------------------- normalize

test('severity: words and numbers', () => {
  assert.strictEqual(normalizeSeverity('CRITICAL'), 'critical');
  assert.strictEqual(normalizeSeverity('warn'), 'medium');
  assert.strictEqual(normalizeSeverity('info'), 'info');
  assert.strictEqual(normalizeSeverity('debug'), 'info');
  assert.strictEqual(normalizeSeverity(9), 'critical');
  assert.strictEqual(normalizeSeverity(5), 'medium');
  assert.strictEqual(normalizeSeverity(1), 'info');
  assert.strictEqual(normalizeSeverity(85), 'critical');
  assert.strictEqual(normalizeSeverity(45), 'medium');
  assert.strictEqual(normalizeSeverity(''), 'info');
});

test('outcome and action from message text', () => {
  assert.strictEqual(normalizeOutcome(null, 'Failed password for root'), 'failure');
  assert.strictEqual(normalizeOutcome(null, 'Accepted password for root'), 'success');
  assert.strictEqual(normalizeOutcome('true', ''), 'success');
  assert.strictEqual(normalizeAction('Sign In', ''), 'login');
  assert.strictEqual(normalizeAction(null, 'Failed login attempt'), 'login');
  assert.strictEqual(normalizeAction('bulk_export', ''), 'export');
  assert.strictEqual(normalizeAction('RoleChange', ''), 'privilege_change');
});

test('normalize: pulls user and IP out of a syslog sentence', () => {
  const rec = parseBuffer('<38>Dec 11 20:00:00 srv sshd[1]: Failed password for root from 203.0.113.7 port 5000 ssh2', {}).records[0];
  const e = normalizeEvent(rec, { receivedAt: '2026-12-11T20:00:01Z' });
  assert.strictEqual(e.user, 'root');
  assert.strictEqual(e.src_ip, '203.0.113.7');
  assert.strictEqual(e.outcome, 'failure');
  assert.strictEqual(e.action, 'login');
  assert.strictEqual(e.host, 'srv');
});

test('normalize: rejects junk IPs and caps message length', () => {
  const e = normalizeEvent({ raw: 'x', format: 'jsonl', fields: { src_ip: 'not-an-ip', message: 'y'.repeat(5000) } }, {});
  assert.strictEqual(e.src_ip, null);
  assert.ok(e.message.length <= 2001);
});

// ----------------------------------------------------------------- rules

function engineWith(alerts) {
  const engine = new RuleEngine(DEFAULT_RULES);
  const original = engine.process.bind(engine);
  engine.process = (e) => {
    const out = original(e) || [];
    for (const a of out) alerts.push(a);
    return out;
  };
  return engine;
}

test('rule: brute force fires at the fifth failure, not before', () => {
  const fired = [];
  const engine = engineWith(fired);
  const base = Date.parse('2026-12-11T20:00:00Z');
  for (let i = 0; i < 4; i++) engine.process(evt({ id: 'e' + i, ts: new Date(base + i * 1000).toISOString(), user: 'ahmed' }));
  assert.strictEqual(fired.filter((a) => a.rule_id === 'brute_force_user').length, 0);
  engine.process(evt({ id: 'e5', ts: new Date(base + 5000).toISOString(), user: 'ahmed' }));
  const hits = fired.filter((a) => a.rule_id === 'brute_force_user');
  assert.strictEqual(hits.length, 1);
  assert.strictEqual(hits[0].count, 5);
  assert.strictEqual(hits[0].entity.user, 'ahmed');
  assert.deepStrictEqual(hits[0].mitre, ['T1110.001']);
});

test('rule: failures for different users do not merge', () => {
  const fired = [];
  const engine = engineWith(fired);
  const base = Date.parse('2026-12-11T20:00:00Z');
  for (let i = 0; i < 4; i++) {
    engine.process(evt({ id: 'a' + i, ts: new Date(base + i * 1000).toISOString(), user: 'u' + i }));
  }
  assert.strictEqual(fired.filter((a) => a.rule_id === 'brute_force_user').length, 0);
});

test('rule: password spraying counts distinct users from one IP', () => {
  const fired = [];
  const engine = engineWith(fired);
  const base = Date.parse('2026-12-11T20:00:00Z');
  for (let i = 0; i < 6; i++) {
    engine.process(evt({ id: 's' + i, ts: new Date(base + i * 2000).toISOString(), user: 'victim' + i, src_ip: '10.9.9.9' }));
  }
  const hits = fired.filter((a) => a.rule_id === 'password_spraying');
  assert.strictEqual(hits.length, 1);
  assert.strictEqual(hits[0].count, 6);
  assert.strictEqual(hits[0].entity.ip, '10.9.9.9');
});

test('rule: successful login after failures is critical', () => {
  const fired = [];
  const engine = engineWith(fired);
  const base = Date.parse('2026-12-11T20:00:00Z');
  for (let i = 0; i < 3; i++) {
    engine.process(evt({ id: 'f' + i, ts: new Date(base + i * 1000).toISOString(), user: 'ahmed' }));
  }
  engine.process(evt({ id: 'ok', ts: new Date(base + 10000).toISOString(), user: 'ahmed', outcome: 'success' }));
  const hits = fired.filter((a) => a.rule_id === 'login_after_failures');
  assert.strictEqual(hits.length, 1);
  assert.strictEqual(hits[0].severity, 'critical');
  assert.ok(hits[0].evidence.indexOf('ok') !== -1);
});

test('rule: port scan needs distinct destination ports', () => {
  const fired = [];
  const engine = engineWith(fired);
  const base = Date.parse('2026-12-11T20:00:00Z');
  for (let i = 0; i < 20; i++) {
    engine.process(evt({ id: 'p' + i, ts: new Date(base + i * 1000).toISOString(), action: 'network', outcome: 'failure', dest_port: 20 + i, src_ip: '10.5.5.5' }));
  }
  assert.strictEqual(fired.filter((a) => a.rule_id === 'port_scan').length, 1);
});

test('rule: same port repeated does not trigger a port scan', () => {
  const fired = [];
  const engine = engineWith(fired);
  const base = Date.parse('2026-12-11T20:00:00Z');
  for (let i = 0; i < 25; i++) {
    engine.process(evt({ id: 'q' + i, ts: new Date(base + i * 1000).toISOString(), action: 'network', outcome: 'failure', dest_port: 443, src_ip: '10.5.5.6' }));
  }
  assert.strictEqual(fired.filter((a) => a.rule_id === 'port_scan').length, 0);
});

test('rule: cooldown suppresses a second alert inside the window', () => {
  const fired = [];
  const engine = engineWith(fired);
  const base = Date.parse('2026-12-11T20:00:00Z');
  for (let i = 0; i < 12; i++) {
    engine.process(evt({ id: 'c' + i, ts: new Date(base + i * 1000).toISOString(), user: 'ahmed' }));
  }
  assert.strictEqual(fired.filter((a) => a.rule_id === 'brute_force_user').length, 1);
});

test('rule: pattern rule fires on a single matching event', () => {
  const fired = [];
  const engine = engineWith(fired);
  engine.process(evt({ id: 'm1', action: 'malware', severity: 'critical', message: 'Trojan detected' }));
  assert.strictEqual(fired.filter((a) => a.rule_id === 'malware_detected').length, 1);
});

test('rule: regex match on the message (encoded PowerShell)', () => {
  const fired = [];
  const engine = engineWith(fired);
  engine.process(evt({ id: 'ps1', action: 'process', message: 'powershell.exe -nop -w hidden -EncodedCommand SQBFAFgA' }));
  assert.strictEqual(fired.filter((a) => a.rule_id === 'encoded_powershell').length, 1);
});

test('rule: validateRule rejects a broken rule', () => {
  assert.ok(validateRule({ id: 'X', kind: 'nope', severity: 'high' }).length >= 2);
  assert.strictEqual(validateRule(DEFAULT_RULES[0]).length, 0);
});

test('rule: every default rule is valid and has both languages', () => {
  for (const rule of DEFAULT_RULES) {
    assert.deepStrictEqual(validateRule(rule), [], rule.id);
    assert.ok(rule.name.ar && rule.name.en, rule.id + ' name');
    assert.ok(rule.mitre.length > 0, rule.id + ' mitre');
  }
});

// --------------------------------------------------------------- anomaly

test('anomaly: silent during learning, fires after it', () => {
  const fired = [];
  const config = configModule.sanitize({ anomaly: { enabled: true, learningEvents: 5 } });
  const engine = new AnomalyEngine(config, (a) => fired.push(a));
  engine.reset();
  const base = Date.parse('2026-12-11T09:00:00Z');
  for (let i = 0; i < 5; i++) {
    engine.process(evt({ id: 'l' + i, ts: new Date(base + i * 60000).toISOString(), user: 'newbie', src_ip: '10.0.0.1' }));
  }
  assert.strictEqual(fired.length, 0, 'learning phase must stay quiet');
  engine.process(evt({ id: 'n1', ts: new Date(base + 10 * 60000).toISOString(), user: 'newbie', src_ip: '10.9.9.9', outcome: 'success' }));
  assert.ok(fired.some((a) => a.rule_id === 'anom_new_ip'), 'new IP must fire after learning');
});

test('anomaly: one IP on eight accounts is flagged', () => {
  const fired = [];
  const config = configModule.sanitize({ anomaly: { enabled: true, learningEvents: 100 } });
  const engine = new AnomalyEngine(config, (a) => fired.push(a));
  engine.reset();
  const base = Date.parse('2026-12-11T09:00:00Z');
  for (let i = 0; i < 8; i++) {
    engine.process(evt({ id: 'x' + i, ts: new Date(base + i * 1000).toISOString(), user: 'acct' + i, src_ip: '10.7.7.7' }));
  }
  assert.strictEqual(fired.filter((a) => a.rule_id === 'anom_shared_ip').length, 1);
});

// ----------------------------------------------------------------- store

test('store: add, query, filter and paginate', () => {
  const config = configModule.sanitize({ maxEvents: 1000 });
  const store = freshStore(config);
  const base = Date.parse('2026-12-11T20:00:00Z');
  const batch = [];
  for (let i = 0; i < 30; i++) {
    batch.push(evt({ ts: new Date(base + i * 1000).toISOString(), user: i % 2 ? 'odd' : 'even', severity: i % 3 === 0 ? 'high' : 'low', message: 'event ' + i }));
  }
  const stored = store.addEvents(batch);
  assert.strictEqual(stored.length, 30);
  assert.ok(stored[0].id);
  assert.strictEqual(store.query({}, { limit: 10 }).total, 30);
  assert.strictEqual(store.query({}, { limit: 10 }).items.length, 10);
  assert.strictEqual(store.query({ user: 'odd' }).total, 15);
  assert.strictEqual(store.query({ severity: ['high'] }).total, 10);
  assert.strictEqual(store.query({ q: 'event 7' }).total, 1);
  assert.strictEqual(store.query({}, { limit: 10, offset: 25 }).items.length, 5);
  assert.strictEqual(store.getEvent(stored[3].id).message, 'event 3');
});

test('store: memory cap keeps the newest events', () => {
  const config = configModule.sanitize({ maxEvents: 1000 });
  const store = freshStore(config);
  config.maxEvents = 10;
  for (let i = 0; i < 25; i++) store.addEvents([evt({ message: 'm' + i })]);
  assert.strictEqual(store.events.length, 10);
  assert.strictEqual(store.events[9].message, 'm24');
});

test('store: risk score rises with severity', () => {
  const config = configModule.sanitize({});
  const store = freshStore(config);
  store.addEvents([evt({ user: 'quiet', severity: 'info' })]);
  store.addEvents([evt({ user: 'noisy', severity: 'critical' }), evt({ user: 'noisy', severity: 'critical' })]);
  assert.ok(store.riskFor('user', 'noisy').score > store.riskFor('user', 'quiet').score);
  assert.ok(store.topEntities(3).length >= 2);
});

test('store: events survive a restart', async () => {
  const config = configModule.sanitize({});
  const store = freshStore(config);
  store.addEvents([evt({ message: 'persisted', ts: new Date().toISOString() })]);
  await store.flush();
  const reloaded = new Store(config).init();
  assert.ok(reloaded.events.some((e) => e.message === 'persisted'));
});

test('store: stats aggregates severities and series', () => {
  const config = configModule.sanitize({});
  const store = freshStore(config);
  const now = Date.now();
  store.addEvents([
    evt({ ts: new Date(now - 60000).toISOString(), severity: 'critical', outcome: 'failure' }),
    evt({ ts: new Date(now - 120000).toISOString(), severity: 'low', outcome: 'success' }),
    evt({ ts: new Date(now - 180000).toISOString(), severity: 'low', outcome: 'failure' })
  ]);
  const s = store.stats(24);
  assert.strictEqual(s.total, 3);
  assert.strictEqual(s.bySeverity.critical, 1);
  assert.strictEqual(s.failures, 2);
  assert.ok(s.series.length > 0);
});

// ---------------------------------------------------------------- alerts

test('alerts: dedupe merges the same rule and entity', () => {
  const config = configModule.sanitize({});
  const store = freshStore(config);
  const alerts = new AlertManager(config, store);
  const first = alerts.create({ rule_id: 'r1', rule_name: { en: 'R', ar: 'ر' }, severity: 'high', entity: { user: 'bob' }, count: 5, evidence: ['e1'], ts: new Date().toISOString(), kind: 'threshold' });
  assert.strictEqual(first.isNew, true);
  const second = alerts.create({ rule_id: 'r1', rule_name: { en: 'R', ar: 'ر' }, severity: 'critical', entity: { user: 'bob' }, count: 7, evidence: ['e2'], ts: new Date().toISOString(), kind: 'threshold' });
  assert.strictEqual(second.isNew, false);
  assert.strictEqual(second.alert.count, 7);
  assert.strictEqual(second.alert.severity, 'critical');
  assert.deepStrictEqual(second.alert.evidence, ['e1', 'e2']);
  assert.strictEqual(alerts.list({}).total, 1);
});

test('alerts: status workflow, notes and validation', () => {
  const config = configModule.sanitize({});
  const store = freshStore(config);
  const alerts = new AlertManager(config, store);
  const { alert } = alerts.create({ rule_id: 'r2', rule_name: { en: 'R2', ar: 'ر٢' }, severity: 'medium', entity: { ip: '1.2.3.4' }, count: 1, evidence: [], ts: new Date().toISOString(), kind: 'pattern' });
  assert.ok(alerts.update(alert.id, { status: 'investigating', note: 'looking' }).alert);
  const updated = alerts.get(alert.id);
  assert.strictEqual(updated.status, 'investigating');
  assert.strictEqual(updated.notes.length, 1);
  assert.ok(alerts.update(alert.id, { status: 'nonsense' }).error);
  assert.strictEqual(alerts.update('missing', { status: 'closed' }), null);
  const counts = alerts.counts();
  assert.strictEqual(counts.openTotal, 1);
});

// ------------------------------------------------------------------ auth

test('auth: login, wrong token, lockout, sessions', () => {
  const config = configModule.sanitize({ token: 'x'.repeat(32), lockout: { maxAttempts: 3, windowMinutes: 10, blockMinutes: 5 } });
  const auth = new Auth(config, null);
  assert.strictEqual(auth.login('wrong', '1.1.1.1').ok, false);
  assert.strictEqual(auth.login('wrong', '1.1.1.1').ok, false);
  const third = auth.login('wrong', '1.1.1.1');
  assert.strictEqual(third.ok, false);
  const locked = auth.login(config.token, '1.1.1.1');
  assert.strictEqual(locked.ok, false);
  assert.strictEqual(locked.error, 'locked');
  const ok = auth.login(config.token, '2.2.2.2');
  assert.strictEqual(ok.ok, true);
  assert.ok(ok.session.csrf.length > 10);
  const session = auth.sessionFromCookie('msid=' + ok.session.id);
  assert.ok(session);
  assert.strictEqual(auth.sessionFromCookie('msid=bogus'), null);
  assert.strictEqual(auth.apiKeyOk(config.token), true);
  assert.strictEqual(auth.apiKeyOk('nope'), false);
});

// ------------------------------------------------------------- audit log

test('audit: hash chain verifies and detects tampering', () => {
  const config = configModule.sanitize({});
  freshStore(config);
  const audit = new AuditLog();
  audit.write('tester', 'one', 'a');
  audit.write('tester', 'two', 'b');
  assert.strictEqual(audit.verify().ok, true);
  const file = path.join(DATA, 'audit.ndjson');
  const lines = fs.readFileSync(file, 'utf8').trim().split('\n');
  const tampered = JSON.parse(lines[0]);
  tampered.detail = 'changed';
  lines[0] = JSON.stringify(tampered);
  fs.writeFileSync(file, lines.join('\n') + '\n');
  const verify = new AuditLog().verify();
  assert.strictEqual(verify.ok, false);
  assert.ok(verify.broken.length > 0);
});

// ------------------------------------------------------------- SMTP / hook

function fakeSmtp() {
  return new Promise((resolve) => {
    const received = [];
    const server = net.createServer((socket) => {
      let mode = 'idle';
      let buffer = '';
      let data = '';
      socket.write('220 fake ESMTP\r\n');
      socket.on('data', (chunk) => {
        buffer += chunk.toString('utf8');
        let idx;
        while ((idx = buffer.indexOf('\r\n')) !== -1) {
          const line = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 2);
          if (mode === 'data') {
            if (line === '.') {
              received.push(data);
              data = '';
              mode = 'idle';
              socket.write('250 queued\r\n');
            } else {
              data += line + '\n';
            }
            continue;
          }
          const upper = line.toUpperCase();
          if (upper.startsWith('EHLO')) socket.write('250-fake\r\n250-AUTH LOGIN PLAIN\r\n250 OK\r\n');
          else if (upper.startsWith('AUTH LOGIN')) socket.write('334 VXNlcm5hbWU6\r\n');
          else if (upper === Buffer.from('user').toString('base64').toUpperCase()) socket.write('334 UGFzc3dvcmQ6\r\n');
          else if (upper === Buffer.from('pass').toString('base64').toUpperCase()) socket.write('235 ok\r\n');
          else if (upper.startsWith('MAIL FROM') || upper.startsWith('RCPT TO')) socket.write('250 ok\r\n');
          else if (upper.startsWith('DATA')) {
            mode = 'data';
            socket.write('354 go\r\n');
          } else if (upper.startsWith('QUIT')) {
            socket.write('221 bye\r\n');
            socket.end();
          } else socket.write('250 ok\r\n');
        }
      });
    });
    server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port, received }));
  });
}

test('notify: SMTP client delivers a message through AUTH LOGIN', async () => {
  const smtp = await fakeSmtp();
  try {
    await sendMail(
      { host: '127.0.0.1', port: smtp.port, secure: false, user: 'user', pass: 'pass', from: 'siem@local', to: 'analyst@local' },
      { subject: 'تنبيه تجربة', text: 'hello from MiniSIEM' }
    );
    assert.strictEqual(smtp.received.length, 1);
    assert.ok(smtp.received[0].indexOf('Subject:') !== -1);
    assert.ok(smtp.received[0].indexOf('From:') !== -1);
  } finally {
    smtp.server.close();
  }
});

test('notify: webhook posts JSON and reports HTTP errors', async () => {
  const bodies = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      bodies.push({ url: req.url, body: JSON.parse(body || '{}') });
      res.statusCode = req.url === '/fail' ? 500 : 200;
      res.end('{}');
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  try {
    await sendWebhook({ url: 'http://127.0.0.1:' + port + '/hook' }, { tool: 'MiniSIEM', test: true });
    assert.strictEqual(bodies.length, 1);
    assert.strictEqual(bodies[0].body.tool, 'MiniSIEM');
    let failed = false;
    try {
      await sendWebhook({ url: 'http://127.0.0.1:' + port + '/fail' }, {});
    } catch (err) {
      failed = true;
    }
    assert.strictEqual(failed, true);
  } finally {
    server.close();
  }
});

test('notify: batching marks alerts notified only for configured channels', async () => {
  const config = configModule.sanitize({});
  const store = freshStore(config);
  const alerts = new AlertManager(config, store);
  const notifier = new Notifier({ config, alerts, log: () => {} });
  const { alert } = alerts.create({ rule_id: 'r3', rule_name: { en: 'R3', ar: 'ر٣' }, severity: 'critical', entity: { user: 'z' }, count: 1, evidence: [], ts: new Date().toISOString(), kind: 'pattern' });
  assert.strictEqual(notifier.pending('email').length, 1);
  config.email.minSeverity = 'critical';
  assert.strictEqual(notifier.pending('email').length, 1);
  config.email.minSeverity = 'high';
  assert.strictEqual(notifier.pending('email').length, 1);
  alert.notified_email = true;
  assert.strictEqual(notifier.pending('email').length, 0);
});

// ------------------------------------------------------------------- API

let app = null;
let cookie = '';
let csrf = '';
let token = '';

async function apiFetch(pathname, opts) {
  const options = Object.assign({ headers: {} }, opts || {});
  options.headers = Object.assign({}, options.headers);
  if (options.body && typeof options.body !== 'string' && !(options.body instanceof FormData)) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(options.body);
  }
  if (cookie && !options.headers.cookie) options.headers.cookie = cookie;
  if (csrf && options.method && options.method !== 'GET') options.headers['X-CSRF-Token'] = options.headers['X-CSRF-Token'] || csrf;
  const res = await fetch('http://127.0.0.1:' + PORT + pathname, options);
  const text = await res.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch (_) {
    data = text;
  }
  return { status: res.status, data, headers: res.headers };
}

test('api: starts, rejects unauthenticated calls, accepts the right token', async () => {
  fs.rmSync(DATA, { recursive: true, force: true });
  const { start } = require(ROOT + '/server/main.js');
  app = await start({ quiet: true, noHandlers: true });
  token = app.system.config.token;

  const unauth = await apiFetch('/api/stats');
  assert.strictEqual(unauth.status, 401);

  const bad = await apiFetch('/api/login', { method: 'POST', body: { token: 'nope' } });
  assert.strictEqual(bad.status, 401);

  const res = await fetch('http://127.0.0.1:' + PORT + '/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token })
  });
  const body = await res.json();
  assert.strictEqual(res.status, 200);
  cookie = res.headers.getSetCookie()[0].split(';')[0];
  csrf = body.csrf;
  assert.ok(cookie.startsWith('msid='));

  const ok = await apiFetch('/api/stats');
  assert.strictEqual(ok.status, 200);
});

test('api: CSRF and cross-origin writes are refused', async () => {
  const noCsrf = await fetch('http://127.0.0.1:' + PORT + '/api/settings', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', cookie },
    body: '{}'
  });
  assert.strictEqual(noCsrf.status, 403);

  const badOrigin = await fetch('http://127.0.0.1:' + PORT + '/api/settings', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', cookie, 'X-CSRF-Token': csrf, Origin: 'http://evil.example' },
    body: '{}'
  });
  assert.strictEqual(badOrigin.status, 403);
});

test('api: ingest with API key, and a wrong key is rejected', async () => {
  const text = JSON.stringify({ ts: '2026-12-11T20:00:00Z', user: 'api-user', action: 'login', outcome: 'failure', severity: 'low', message: 'api event' });
  const bad = await apiFetch('/api/ingest', { method: 'POST', body: text, headers: { 'X-API-Key': 'wrong', 'Content-Type': 'application/x-ndjson' } });
  assert.strictEqual(bad.status, 401);
  const good = await apiFetch('/api/ingest?source=api-test', { method: 'POST', body: text, headers: { 'X-API-Key': token, 'Content-Type': 'application/x-ndjson' } });
  assert.strictEqual(good.status, 200);
  assert.strictEqual(good.data.accepted, 1);
  const events = await apiFetch('/api/events?q=api-user');
  assert.strictEqual(events.data.total, 1);
  assert.strictEqual(events.data.items[0].source, 'api-test');
});

test('api: multipart upload ingests a CSV file', async () => {
  const csv = 'ts,user,action,outcome,severity,message\n2026-12-11T20:00:00Z,csv-user,login,failure,low,from csv\n2026-12-11T20:00:01Z,csv-user,login,failure,low,from csv again\n';
  const boundary = '----testboundary';
  const body =
    '--' + boundary + '\r\nContent-Disposition: form-data; name="file"; filename="x.csv"\r\nContent-Type: text/csv\r\n\r\n' + csv + '\r\n' +
    '--' + boundary + '\r\nContent-Disposition: form-data; name="format"\r\n\r\nauto\r\n' +
    '--' + boundary + '--\r\n';
  const res = await fetch('http://127.0.0.1:' + PORT + '/api/upload', {
    method: 'POST',
    headers: { 'Content-Type': 'multipart/form-data; boundary=' + boundary, cookie, 'X-CSRF-Token': csrf },
    body
  });
  const data = await res.json();
  assert.strictEqual(res.status, 200);
  assert.strictEqual(data.format, 'csv');
  assert.strictEqual(data.accepted, 2);
});

test('api: the same uploaded file twice is not ingested twice', async () => {
  const csv = 'ts,user,action\n2026-12-11T21:00:00Z,dup-user,login\n';
  const boundary = '----dupe';
  const makeBody = () => '--' + boundary + '\r\nContent-Disposition: form-data; name="file"; filename="dup.csv"\r\n\r\n' + csv + '\r\n--' + boundary + '--\r\n';
  const send = () =>
    fetch('http://127.0.0.1:' + PORT + '/api/upload', {
      method: 'POST',
      headers: { 'Content-Type': 'multipart/form-data; boundary=' + boundary, cookie, 'X-CSRF-Token': csrf },
      body: makeBody()
    }).then((r) => r.json());
  const first = await send();
  const second = await send();
  assert.strictEqual(first.accepted, 1);
  assert.strictEqual(second.accepted, 0);
  assert.strictEqual(second.duplicate, true);
});

test('api: alerts endpoint, status update and detail evidence', async () => {
  const list = await apiFetch('/api/alerts');
  assert.strictEqual(list.status, 200);
  assert.ok(Array.isArray(list.data.items));
  const demo = await apiFetch('/api/demo', { method: 'POST', body: {} });
  assert.ok(demo.data.accepted > 0);
  const after = await apiFetch('/api/alerts?limit=5');
  assert.ok(after.data.total > 0);
  const id = after.data.items[0].id;
  const detail = await apiFetch('/api/alerts/' + id);
  assert.ok(detail.data.alert);
  assert.ok(Array.isArray(detail.data.evidence));
  const updated = await apiFetch('/api/alerts/' + id, { method: 'POST', body: { status: 'investigating', note: 'checking' } });
  assert.strictEqual(updated.data.alert.status, 'investigating');
  assert.strictEqual(updated.data.alert.notes.length, 1);
});

test('api: rules read, save, reject invalid, toggle, reset', async () => {
  const list = await apiFetch('/api/rules');
  assert.ok(list.data.rules.length >= 12);
  const rule = JSON.parse(JSON.stringify(list.data.rules[0]));
  rule.threshold = 9;
  const saved = await apiFetch('/api/rules', { method: 'POST', body: { rule } });
  assert.strictEqual(saved.status, 200);
  assert.strictEqual(saved.data.rule.threshold, 9);

  const invalid = await apiFetch('/api/rules', { method: 'POST', body: { rule: { id: 'bad id!', kind: 'x' } } });
  assert.strictEqual(invalid.status, 400);

  const toggled = await apiFetch('/api/rules/' + rule.id + '/toggle', { method: 'POST', body: {} });
  assert.strictEqual(toggled.data.rule.enabled, false);

  const reset = await apiFetch('/api/rules/reset', { method: 'POST', body: {} });
  assert.strictEqual(reset.data.rules[0].threshold, 5);
});

test('api: settings hide the password and keep it when saved back as ***', async () => {
  const before = await apiFetch('/api/settings');
  assert.strictEqual(before.data.email.pass, '');
  await apiFetch('/api/settings', { method: 'POST', body: { email: { pass: 'secret-pass', host: 'smtp.test' } } });
  const after = await apiFetch('/api/settings');
  assert.strictEqual(after.data.email.pass, '***');
  await apiFetch('/api/settings', { method: 'POST', body: { email: { pass: '***', host: 'smtp.test' } } });
  assert.strictEqual(app.system.config.email.pass, 'secret-pass');
  const noToken = JSON.stringify(after.data);
  assert.ok(noToken.indexOf(token) === -1, 'the API must never return the token');
});

test('api: export events as CSV and JSONL', async () => {
  const csv = await apiFetch('/api/export/events?fmt=csv');
  assert.strictEqual(csv.status, 200);
  assert.ok(String(csv.headers.get('content-disposition')).indexOf('.csv') !== -1);
  const lines = String(csv.data).trim().split('\r\n');
  assert.ok(lines.length > 1);
  assert.ok(lines[0].indexOf('ts') !== -1);

  const jsonl = await apiFetch('/api/export/events?fmt=jsonl');
  const rows = String(jsonl.data).trim().split('\n').map((l) => JSON.parse(l));
  assert.ok(rows.length > 0);
  assert.ok(rows[0].id);

  const alertCsv = await apiFetch('/api/export/alerts?fmt=csv');
  assert.ok(String(alertCsv.data).indexOf('rule_id') !== -1);
});

test('api: CSV export neutralises formula injection', async () => {
  await apiFetch('/api/ingest?source=inject', {
    method: 'POST',
    body: JSON.stringify({ ts: '2026-12-11T22:00:00Z', user: 'x', message: '=HYPERLINK("http://evil")', severity: 'low', action: 'read' }),
    headers: { 'X-API-Key': token }
  });
  const csv = await apiFetch('/api/export/events?fmt=csv&q=HYPERLINK');
  assert.ok(String(csv.data).indexOf("'=HYPERLINK") !== -1);
});

test('api: path traversal and unknown paths are refused', async () => {
  const trav = await fetch('http://127.0.0.1:' + PORT + '/../server/main.js', { headers: { cookie } });
  assert.ok(trav.status === 400 || trav.status === 403 || trav.status === 404);
  const unknown = await apiFetch('/api/nope');
  assert.strictEqual(unknown.status, 404);
});

test('api: entity investigation returns totals and events', async () => {
  const res = await apiFetch('/api/entities/ip/10.0.0.9');
  assert.strictEqual(res.status, 200);
  assert.ok(res.data.summary.totals.events > 0);
  assert.ok(res.data.summary.hours.length === 24);
});

test('api: inbox scan ingests a dropped file and moves it away', async () => {
  const inbox = app.system.paths.inbox;
  fs.writeFileSync(path.join(inbox, 'dropped.log'), 'ts=2026-12-11T23:00:00Z user=inbox-user action=login outcome=success severity=low msg="hi"\n', 'utf8');
  const old = new Date(Date.now() - 5000);
  fs.utimesSync(path.join(inbox, 'dropped.log'), old, old);
  const scan = await apiFetch('/api/inbox/scan', { method: 'POST', body: {} });
  assert.strictEqual(scan.status, 200);
  assert.ok(scan.data.result.events >= 1);
  assert.strictEqual(fs.existsSync(path.join(inbox, 'dropped.log')), false);
});

test('api: audit log records actions and verifies', async () => {
  const entries = await apiFetch('/api/audit?limit=20');
  assert.ok(entries.data.entries.length > 0);
  const verify = await apiFetch('/api/audit/verify');
  assert.strictEqual(verify.data.ok, true);
});

test('api: bootstrap exposes language and counts', async () => {
  const boot = await apiFetch('/api/bootstrap');
  assert.strictEqual(boot.status, 200);
  assert.ok(boot.data.csrf);
  assert.ok(boot.data.counts.events > 0);
  assert.strictEqual(boot.data.version, '3.0.0');
});

// --------------------------------------------------------------- frontend

test('ui: every t() key used by the front end exists in both languages', () => {
  const dict = fs.readFileSync(path.join(ROOT, 'public', 'i18n.js'), 'utf8');
  const used = new Set();
  for (const file of ['app.js', 'views1.js', 'views2.js']) {
    const src = fs.readFileSync(path.join(ROOT, 'public', file), 'utf8');
    const re = /\bt\(\s*'([a-zA-Z0-9_]+)'/g;
    let m;
    while ((m = re.exec(src))) used.add(m[1]);
  }
  const arBlock = dict.slice(dict.indexOf('ar: {'), dict.indexOf('en: {'));
  const enBlock = dict.slice(dict.indexOf('en: {'));
  const missing = [];
  for (const key of used) {
    if (arBlock.indexOf(key + ':') === -1) missing.push('ar:' + key);
    if (enBlock.indexOf(key + ':') === -1) missing.push('en:' + key);
  }
  assert.deepStrictEqual(missing, []);
});

test('ui: index.html loads only local assets and no inline scripts', () => {
  const html = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
  assert.ok(html.indexOf('<script src="/app.js">') !== -1);
  assert.strictEqual(/<script(?![^>]*src=)/.test(html), false);
  assert.strictEqual(/on(click|load)=/i.test(html), false);
});

// -------------------------------------------------------------------- main

(async () => {
  console.log('MiniSIEM test suite\n');
  const ok = await run();
  if (app) await app.close();
  process.exit(ok ? 0 : 1);
})();
