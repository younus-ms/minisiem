'use strict';
// Turns parser output into the canonical event schema used by the store,
// the rule engine and the UI.

const { isIp, truncate, nowIso } = require('./util');
const { parseTimestamp } = require('./parsers');

const ALIASES = {
  ts: ['ts', 'time', 'timestamp', '@timestamp', 'datetime', 'date', 'event_time', 'eventtime', 'event_timestamp', 'logged_at', 'created_at', 'occurred_at', 'rt', 'start'],
  host: ['host', 'hostname', 'computer', 'device', 'device_name', 'server', 'agent_host', 'machine', 'node'],
  user: ['user', 'username', 'user_name', 'account', 'account_name', 'actor', 'principal', 'src_user', 'suser', 'login', 'uid_name'],
  src_ip: ['src_ip', 'source_ip', 'src', 'ip', 'client_ip', 'remote_ip', 'source_address', 'srcaddr', 'ip_address', 'caller_ip'],
  dest_ip: ['dest_ip', 'dst_ip', 'destination_ip', 'dst', 'dest', 'target_ip', 'dstaddr'],
  dest_port: ['dest_port', 'dst_port', 'destination_port', 'dport', 'dstport', 'port'],
  action: ['action', 'event', 'event_type', 'eventtype', 'operation', 'op', 'activity', 'event_name', 'name', 'event_id', 'type'],
  outcome: ['outcome', 'result', 'status', 'state', 'success', 'auth_result'],
  severity: ['severity', 'level', 'sev', 'priority', 'log_level', 'criticality'],
  message: ['message', 'msg', 'description', 'text', 'detail', 'details', 'summary', 'event_description'],
  source: ['source', 'app', 'application', 'program', 'service', 'product', 'vendor', 'channel', 'log_source', 'sensor'],
  bytes: ['bytes', 'bytes_out', 'size', 'length', 'sent_bytes', 'out_bytes'],
  url: ['url', 'uri', 'path', 'request', 'request_url'],
  session: ['session', 'session_id', 'sid'],
  mitre: ['mitre', 'technique', 'attack_id', 'mitre_technique']
};

function lowerKeys(fields) {
  const out = {};
  for (const key of Object.keys(fields || {})) {
    out[String(key).toLowerCase()] = fields[key];
  }
  return out;
}

function pick(fields, names) {
  for (const name of names) {
    const v = fields[name];
    if (v !== undefined && v !== null && v !== '') return v;
  }
  return null;
}

const SEV_WORDS = {
  critical: ['critical', 'crit', 'fatal', 'emergency', 'emerg', 'alert', 'severe'],
  high: ['high', 'error', 'err', 'major', 'danger'],
  medium: ['medium', 'med', 'warning', 'warn', 'moderate'],
  low: ['low', 'notice', 'minor'],
  info: ['info', 'informational', 'debug', 'trace', 'verbose', 'ok']
};

function normalizeSeverity(value) {
  if (value === null || value === undefined || value === '') return 'info';
  const s = String(value).trim().toLowerCase();
  for (const sev of ['critical', 'high', 'medium', 'low', 'info']) {
    if (SEV_WORDS[sev].indexOf(s) !== -1) return sev;
  }
  if (/^\d+$/.test(s)) {
    const n = parseInt(s, 10);
    // 1-10 scale (9-10 critical) and 0-100 scale (80+ critical). Word values
    // are always preferred; this is the documented fallback for numbers.
    if (n <= 10) {
      if (n >= 9) return 'critical';
      if (n >= 7) return 'high';
      if (n >= 5) return 'medium';
      if (n >= 3) return 'low';
      return 'info';
    }
    if (n >= 80) return 'critical';
    if (n >= 50) return 'high';
    if (n >= 30) return 'medium';
    if (n >= 10) return 'low';
    return 'info';
  }
  if (/^crit/.test(s)) return 'critical';
  if (/^err|fail|denied|deny|reject|block/.test(s)) return 'high';
  if (/^warn/.test(s)) return 'medium';
  return 'info';
}

const OUTCOME_FAIL = /fail|denied|deny|invalid|reject|error|blocked|refused|unauthor|forbidden|expired|locked|timeout/i;
const OUTCOME_OK = /success|accept|allow|ok\b|granted|complete|pass|approved|logged in|succeeded/i;

function normalizeOutcome(value, message) {
  if (value !== null && value !== undefined && value !== '') {
    const s = String(value).trim().toLowerCase();
    if (/^(true|1|yes|success|succeeded|ok|allowed|granted)$/.test(s)) return 'success';
    if (/^(false|0|no|failure|failed|denied|blocked|invalid|rejected|error)$/.test(s)) return 'failure';
    if (OUTCOME_FAIL.test(s)) return 'failure';
    if (OUTCOME_OK.test(s)) return 'success';
  }
  if (message) {
    if (OUTCOME_FAIL.test(message)) return 'failure';
    if (OUTCOME_OK.test(message)) return 'success';
  }
  return 'unknown';
}

const ACTION_MAP = [
  [/^(log[\s_-]?in|sign[\s_-]?in|auth|authenticate|authentication|logon)$/, 'login'],
  [/^(log[\s_-]?out|sign[\s_-]?off|logout)$/, 'logout'],
  [/^(login[\s_-]?fail|auth[\s_-]?fail|failed[\s_-]?login|logon[\s_-]?fail)$/, 'login'],
  [/^(password[\s_-]?change|change[\s_-]?password|passwd|reset[\s_-]?password)$/, 'password_change'],
  [/^(role[\s_-]?change|privilege|grant|revoke|permission[\s_-]?change|add[\s_-]?admin)$/, 'privilege_change'],
  [/^(export|download|dump|backup)/, 'export'],
  [/^(import|upload|ingest)/, 'import'],
  [/^(print|printing)/, 'print'],
  [/^(delete|remove|purge)/, 'delete'],
  [/^(create|add|insert|new)/, 'create'],
  [/^(update|edit|modify|change)/, 'update'],
  [/^(read|view|open|access|get|list|query)/, 'read'],
  [/^(card[\s_-]?redeem|redeem|voucher|recharge)/, 'card_redeem'],
  [/^(card[\s_-]?guess|guess[\s_-]?card)/, 'card_guess'],
  [/^(process|exec|execute|command|cmd|shell)/, 'process'],
  [/^(network|connect|connection|traffic|flow)/, 'network'],
  [/^(firewall|deny|drop|block)/, 'firewall'],
  [/^(scan|port[\s_-]?scan|probe)/, 'scan'],
  [/^(malware|virus|trojan|ransom|av[\s_-]?hit)/, 'malware'],
  [/^(config|setting|settings)/, 'config'],
  [/^(approve|approval)/, 'approve'],
  [/^(reject|rejection|deny[\s_-]?request)/, 'reject']
];

function normalizeAction(value, message) {
  const raw = value !== null && value !== undefined && value !== '' ? String(value) : message ? '' : '';
  const s = String(raw).trim().toLowerCase();
  if (s) {
    for (const [re, action] of ACTION_MAP) {
      if (re.test(s)) return action;
    }
    // Compound names such as "bulk_export" or "admin.role_change".
    for (const token of s.split(/[\s._\-]+/).filter(Boolean)) {
      for (const [re, action] of ACTION_MAP) {
        if (re.test(token)) return action;
      }
    }
    return s.replace(/\s+/g, '_').slice(0, 64);
  }
  const msg = String(message || '').toLowerCase();
  if (/fail.*(login|password|auth)|(login|auth).*fail/.test(msg)) return 'login';
  if (/log[\s-]?in|sign[\s-]?in|logon/.test(msg)) return 'login';
  if (/export|download/.test(msg)) return 'export';
  if (/print/.test(msg)) return 'print';
  return 'event';
}

const SENSITIVE_ACTIONS = ['export', 'print', 'delete', 'privilege_change', 'password_change', 'config', 'import'];

function asString(v) {
  if (v === null || v === undefined) return null;
  if (typeof v === 'object') {
    try {
      return JSON.stringify(v).slice(0, 500);
    } catch (_) {
      return null;
    }
  }
  return String(v);
}

function normalizeEvent(record, ctx) {
  const context = ctx || {};
  const fields = lowerKeys(record.fields);
  const raw = truncate(record.raw || '', 8000);
  const receivedAt = context.receivedAt || nowIso();

  let ts = record.ts || null;
  if (!ts) {
    const rawTs = pick(fields, ALIASES.ts);
    ts = rawTs !== null ? parseTimestamp(rawTs, context.reference) : null;
  }
  if (!ts) ts = receivedAt;

  const message = truncate(asString(pick(fields, ALIASES.message)) || raw || '', 2000);
  const severity = normalizeSeverity(pick(fields, ALIASES.severity));
  const outcome = normalizeOutcome(pick(fields, ALIASES.outcome), message);
  const action = normalizeAction(pick(fields, ALIASES.action), message);

  let srcIp = asString(pick(fields, ALIASES.src_ip));
  if (srcIp && !isIp(srcIp)) {
    const m = srcIp.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
    srcIp = m ? m[1] : null;
  }
  let destIp = asString(pick(fields, ALIASES.dest_ip));
  if (destIp && !isIp(destIp)) destIp = null;

  const destPortRaw = pick(fields, ALIASES.dest_port);
  const destPort = destPortRaw !== null && /^\d{1,5}$/.test(String(destPortRaw).trim()) ? parseInt(destPortRaw, 10) : null;

  const bytesRaw = pick(fields, ALIASES.bytes);
  const bytes = bytesRaw !== null && /^\d+$/.test(String(bytesRaw).trim()) ? parseInt(bytesRaw, 10) : null;

  let user = asString(pick(fields, ALIASES.user));
  if (!user && message) {
    // Syslog and plain text keep the actor inside the sentence.
    const m = message.match(/(?:for(?: invalid user)?|user|username|account)[=: ]+([\w.@\\-]{2,64})/i);
    if (m) user = m[1];
  }
  if (!srcIp && message) {
    const m = message.match(/\bfrom\s+(\d{1,3}(?:\.\d{1,3}){3})\b/);
    if (m) srcIp = m[1];
  }
  const host = asString(pick(fields, ALIASES.host));
  const source = asString(pick(fields, ALIASES.source)) || context.sourceHint || record.format || 'unknown';

  const mitreRaw = pick(fields, ALIASES.mitre);
  const mitre = mitreRaw
    ? String(mitreRaw)
        .split(/[,;\s]+/)
        .map((s) => s.trim().toUpperCase())
        .filter((s) => /^T\d{4}(\.\d{3})?$/.test(s))
    : [];

  const tags = [];
  if (outcome === 'failure') tags.push('failure');
  if (severity === 'critical') tags.push('critical');
  if (SENSITIVE_ACTIONS.indexOf(action) !== -1) tags.push('sensitive');

  const hour = new Date(ts).getUTCHours();

  return {
    id: null,
    ts,
    received_at: receivedAt,
    source: truncate(source, 64),
    host: host ? truncate(host, 128) : null,
    user: user ? truncate(user, 128) : null,
    src_ip: srcIp || null,
    dest_ip: destIp || null,
    dest_port: destPort,
    action: action || 'event',
    outcome,
    severity,
    message,
    mitre,
    tags,
    bytes,
    url: asString(pick(fields, ALIASES.url)),
    session: asString(pick(fields, ALIASES.session)),
    hour,
    format: record.format || 'text',
    raw,
    fields: sanitizeFields(fields)
  };
}

// Keeps the original fields but caps size so one giant record cannot blow up
// memory or the UI.
function sanitizeFields(fields) {
  const out = {};
  let budget = 60;
  for (const key of Object.keys(fields)) {
    if (budget-- <= 0) break;
    const v = fields[key];
    if (v === null || v === undefined) continue;
    out[key] = typeof v === 'object' ? truncate(asString(v), 500) : truncate(String(v), 500);
  }
  return out;
}

module.exports = {
  normalizeEvent,
  normalizeSeverity,
  normalizeOutcome,
  normalizeAction,
  SENSITIVE_ACTIONS
};
