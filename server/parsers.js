'use strict';
// Format detection and parsing: JSONL / JSON array / CSV / syslog (RFC3164 +
// RFC5424) / CEF / key=value text / plain text.
// Every parser returns records of { raw, fields, format } and normalize.js
// turns those into the canonical event schema.

const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };

function pad(n) {
  return String(n).padStart(2, '0');
}

// Parses many timestamp shapes into an ISO string, or null.
function parseTimestamp(input, reference) {
  if (input === null || input === undefined || input === '') return null;
  const ref = reference instanceof Date ? reference : new Date();

  if (typeof input === 'number' || /^\d{10}(\.\d+)?$/.test(String(input)) || /^\d{13}$/.test(String(input))) {
    const n = Number(input);
    if (!Number.isFinite(n)) return null;
    const ms = String(Math.trunc(n)).length >= 13 ? n : n * 1000;
    const d = new Date(ms);
    return isNaN(d.getTime()) ? null : d.toISOString();
  }

  const s = String(input).trim();
  if (!s) return null;

  // ISO 8601, with or without timezone / fractional seconds.
  if (/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?$/.test(s)) {
    let iso = s.replace(' ', 'T');
    if (!/(Z|[+-]\d{2}:?\d{2})$/.test(iso)) iso += 'Z';
    if (/[+-]\d{4}$/.test(iso)) iso = iso.slice(0, -5) + iso.slice(-5, -2) + ':' + iso.slice(-2);
    const d = new Date(iso);
    if (!isNaN(d.getTime())) return d.toISOString();
  }
  // Date only.
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) {
    const d = new Date(s + 'T00:00:00Z');
    return isNaN(d.getTime()) ? null : d.toISOString();
  }
  // Slashes / dots: 2026/11/26 21:17:05 or 26/11/2026 21:17:05
  let m = s.match(/^(\d{4})[/.](\d{1,2})[/.](\d{1,2})(?:[ T](\d{1,2}):(\d{2})(?::(\d{2}))?)?/);
  if (m) {
    const d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0)));
    return isNaN(d.getTime()) ? null : d.toISOString();
  }
  m = s.match(/^(\d{1,2})[/.](\d{1,2})[/.](\d{4})(?:[ T](\d{1,2}):(\d{2})(?::(\d{2}))?)?/);
  if (m) {
    const d = new Date(Date.UTC(+m[3], +m[2] - 1, +m[1], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0)));
    return isNaN(d.getTime()) ? null : d.toISOString();
  }
  // Syslog style: Nov 26 21:17:05 (year inferred from the reference date).
  m = s.match(/^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})/);
  if (m) {
    const mon = MONTHS[m[1].toLowerCase()];
    if (mon !== undefined) {
      let year = ref.getUTCFullYear();
      let d = new Date(Date.UTC(year, mon, +m[2], +m[3], +m[4], +m[5]));
      if (d.getTime() - ref.getTime() > 24 * 3600 * 1000) {
        year -= 1;
        d = new Date(Date.UTC(year, mon, +m[2], +m[3], +m[4], +m[5]));
      }
      return d.toISOString();
    }
  }
  // dd/MMM/yyyy:HH:mm:ss (Apache style)
  m = s.match(/^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})/);
  if (m) {
    const mon = MONTHS[m[2].toLowerCase()];
    if (mon !== undefined) {
      const d = new Date(Date.UTC(+m[3], mon, +m[1], +m[4], +m[5], +m[6]));
      return isNaN(d.getTime()) ? null : d.toISOString();
    }
  }
  const fallback = new Date(s);
  return isNaN(fallback.getTime()) ? null : fallback.toISOString();
}

function stripBom(text) {
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

function detectFormat(text, filename) {
  const sample = stripBom(String(text || '')).split(/\r?\n/).filter((l) => l.trim()).slice(0, 20);
  if (!sample.length) return 'text';
  const first = sample[0].trim();
  if (first.startsWith('{') || first.startsWith('[')) {
    try {
      JSON.parse(first.startsWith('[') ? first.replace(/,\s*$/, '') + ']' : first);
      return 'jsonl';
    } catch (_) {
      // A truncated JSON array still counts as JSON.
      if (first.startsWith('[')) return 'jsonl';
    }
  }
  if (/^<\d{1,3}>/.test(first) || /^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+/.test(first)) return 'syslog';
  if (first.startsWith('CEF:')) return 'cef';
  if (filename && /\.(csv|tsv)$/i.test(filename)) return 'csv';
  const delim = guessDelimiter(first);
  if (delim) {
    const counts = sample.slice(0, 5).map((l) => countOutsideQuotes(l, delim));
    if (counts.length > 1 && counts.every((c) => c === counts[0]) && counts[0] >= 1) return 'csv';
  }
  if (/\b\w[\w.-]*=/.test(first) && (first.match(/\b\w[\w.-]*=/g) || []).length >= 2) return 'text';
  return 'text';
}

function guessDelimiter(line) {
  let best = null;
  let bestCount = 0;
  for (const d of [',', ';', '\t', '|']) {
    const c = countOutsideQuotes(line, d);
    if (c > bestCount) {
      bestCount = c;
      best = d;
    }
  }
  return bestCount >= 1 ? best : null;
}

function countOutsideQuotes(line, delim) {
  let inQuotes = false;
  let count = 0;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') i++;
      else inQuotes = !inQuotes;
    } else if (ch === delim && !inQuotes) count++;
  }
  return count;
}

function splitCsvLine(line, delim) {
  const out = [];
  let cur = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"') {
        if (line[i + 1] === '"') {
          cur += '"';
          i++;
        } else inQuotes = false;
      } else cur += ch;
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === delim) {
      out.push(cur);
      cur = '';
    } else cur += ch;
  }
  out.push(cur);
  return out.map((v) => v.trim());
}

function headerKey(name) {
  return String(name || '')
    .trim()
    .toLowerCase()
    .replace(/\s+/g, '_')
    .replace(/[^a-z0-9_.-]/g, '');
}

function parseCsv(text) {
  const lines = stripBom(String(text)).split(/\r?\n/).filter((l) => l.trim());
  if (!lines.length) return [];
  const delim = guessDelimiter(lines[0]) || ',';
  const header = splitCsvLine(lines[0], delim).map(headerKey);
  const records = [];
  for (let i = 1; i < lines.length; i++) {
    const cells = splitCsvLine(lines[i], delim);
    const fields = {};
    let hasValue = false;
    header.forEach((key, idx) => {
      if (!key) return;
      const v = cells[idx] === undefined ? '' : cells[idx];
      if (v !== '') hasValue = true;
      fields[key] = v;
    });
    if (hasValue) records.push({ raw: lines[i], fields, format: 'csv' });
  }
  return records;
}

const SYSLOG_PRI = /^<(\d{1,3})>/;

function syslogSeverity(pri) {
  const sev = pri & 7; // 0 emerg ... 7 debug
  if (sev <= 2) return 'critical';
  if (sev === 3) return 'high';
  if (sev === 4) return 'medium';
  if (sev === 5 || sev === 6) return 'low';
  return 'info';
}

function parseSyslogLine(line, reference) {
  let rest = line;
  let pri = null;
  const pm = rest.match(SYSLOG_PRI);
  if (pm) {
    pri = parseInt(pm[1], 10);
    rest = rest.slice(pm[0].length);
  }
  const fields = {};
  if (pri !== null) {
    fields.pri = pri;
    fields.facility = Math.floor(pri / 8);
    fields.severity = syslogSeverity(pri);
  }
  // RFC5424
  let m = rest.match(/^1\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\[[^\]]*\]|-)\s+(.*)$/);
  if (m) {
    fields.timestamp = m[1];
    fields.host = m[2];
    fields.app = m[3];
    fields.pid = m[4];
    fields.msgid = m[5];
    fields.message = m[7].trim();
    return { raw: line, fields, format: 'syslog', ts: parseTimestamp(m[1], reference) };
  }
  // RFC3164
  m = rest.match(/^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s:\[]+)(?:\[(\d+)\])?:?\s?(.*)$/);
  if (m) {
    fields.timestamp = m[1];
    fields.host = m[2];
    fields.app = m[3];
    if (m[4]) fields.pid = m[4];
    fields.message = m[5];
    return { raw: line, fields, format: 'syslog', ts: parseTimestamp(m[1], reference) };
  }
  // Bare "app: message"
  m = rest.match(/^([\w.-]+)(?:\[(\d+)\])?:\s*(.*)$/);
  if (m) {
    fields.app = m[1];
    if (m[2]) fields.pid = m[2];
    fields.message = m[3];
    return { raw: line, fields, format: 'syslog', ts: null };
  }
  fields.message = rest;
  return { raw: line, fields, format: 'syslog', ts: null };
}

function unescapeCef(v) {
  return v.replace(/\\=/g, '=').replace(/\\\|/g, '|').replace(/\\\\/g, '\\').replace(/\\n/g, '\n').replace(/\\r/g, '\r');
}

function parseCefLine(line) {
  const parts = [];
  let cur = '';
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '\\' && i + 1 < line.length) {
      cur += ch + line[i + 1];
      i++;
    } else if (ch === '|' && parts.length < 7) {
      parts.push(cur);
      cur = '';
    } else cur += ch;
  }
  parts.push(cur);
  const fields = {};
  if (parts.length >= 8) {
    fields.cef_vendor = unescapeCef(parts[1]);
    fields.cef_product = unescapeCef(parts[2]);
    fields.cef_version = unescapeCef(parts[3]);
    fields.event_id = unescapeCef(parts[4]);
    fields.message = unescapeCef(parts[5]);
    const sev = unescapeCef(parts[6]).trim().toLowerCase();
    fields.cef_severity = sev;
    fields.severity = /^(high|10|9|8|7)$/.test(sev)
      ? 'high'
      : /^(critical|very-high)$/.test(sev)
        ? 'critical'
        : /^(medium|6|5|4)$/.test(sev)
          ? 'medium'
          : /^(low|3|2|1)$/.test(sev)
            ? 'low'
            : 'info';
    const ext = parts.slice(7).join('|');
    const re = /([A-Za-z0-9_.-]+)=((?:"(?:\\.|[^"])*")|\S+)/g;
    let mm;
    while ((mm = re.exec(ext))) {
      let v = mm[2];
      if (v.startsWith('"') && v.endsWith('"')) v = v.slice(1, -1);
      fields[mm[1].toLowerCase()] = unescapeCef(v);
    }
  } else {
    fields.message = line;
  }
  const ts = fields.rt || fields.start || fields.end || null;
  return { raw: line, fields, format: 'cef', ts: ts ? parseTimestamp(ts) : null };
}

const KV_RE = /([A-Za-z_][\w.\-]*)=(?:"((?:\\.|[^"])*)"|'((?:\\.|[^'])*)'|(\[[^\]]*\])|(\S+))/g;

function parseTextLine(line) {
  const fields = {};
  let m;
  KV_RE.lastIndex = 0;
  let pairs = 0;
  while ((m = KV_RE.exec(line))) {
    const key = m[1].toLowerCase();
    const value = m[2] !== undefined ? m[2] : m[3] !== undefined ? m[3] : m[4] !== undefined ? m[4] : m[5];
    fields[key] = value;
    pairs++;
  }
  if (pairs === 0) {
    // Plain sentence: pull out what we safely can.
    const ip = line.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
    if (ip) fields.src_ip = ip[1];
    const user = line.match(/\b(?:user|username|account|for)\s*[=:]?\s*([\w.@\\-]{2,64})/i);
    if (user) fields.user = user[1];
  }
  fields.message = fields.message || fields.msg || line;
  return { raw: line, fields, format: 'text', ts: null };
}

function parseBuffer(text, opts) {
  const options = opts || {};
  const reference = options.reference || new Date();
  const body = stripBom(String(text || ''));
  const format = options.format && options.format !== 'auto' ? options.format : detectFormat(body, options.filename);
  const errors = [];
  let records = [];

  if (format === 'jsonl') {
    const trimmed = body.trim();
    if (trimmed.startsWith('[')) {
      try {
        const arr = JSON.parse(trimmed);
        if (Array.isArray(arr)) {
          records = arr.map((obj, i) => ({
            raw: JSON.stringify(obj),
            fields: obj && typeof obj === 'object' ? flattenObject(obj) : { message: String(obj) },
            format: 'jsonl',
            index: i
          }));
        }
      } catch (err) {
        errors.push('json-array: ' + err.message);
      }
    } else {
      body.split(/\r?\n/).forEach((line, i) => {
        const t = line.trim();
        if (!t) return;
        try {
          const obj = JSON.parse(t);
          if (Array.isArray(obj)) {
            obj.forEach((o) => records.push({ raw: JSON.stringify(o), fields: o && typeof o === 'object' ? flattenObject(o) : { message: String(o) }, format: 'jsonl' }));
          } else if (obj && typeof obj === 'object') {
            records.push({ raw: t, fields: flattenObject(obj), format: 'jsonl', index: i });
          } else {
            records.push({ raw: t, fields: { message: String(obj) }, format: 'jsonl', index: i });
          }
        } catch (err) {
          errors.push('line ' + (i + 1) + ': ' + err.message);
        }
      });
    }
  } else if (format === 'csv') {
    records = parseCsv(body);
  } else if (format === 'syslog') {
    body.split(/\r?\n/).forEach((line) => {
      if (line.trim()) records.push(parseSyslogLine(line, reference));
    });
  } else if (format === 'cef') {
    body.split(/\r?\n/).forEach((line) => {
      if (line.trim()) records.push(parseCefLine(line));
    });
  } else {
    body.split(/\r?\n/).forEach((line) => {
      if (line.trim()) records.push(parseTextLine(line));
    });
  }

  return { format, records, errors };
}

// Flattens nested objects one level deep into dotted keys, and keeps the
// original nested object under `_raw_object` for reference.
function flattenObject(obj) {
  const out = {};
  for (const key of Object.keys(obj)) {
    const val = obj[key];
    if (val && typeof val === 'object' && !Array.isArray(val)) {
      for (const sub of Object.keys(val)) {
        out[key + '.' + sub] = val[sub];
        if (!(sub in out)) out[sub] = val[sub];
      }
    } else if (Array.isArray(val)) {
      out[key] = val.join(', ');
    } else {
      out[key] = val;
    }
  }
  return out;
}

module.exports = {
  parseTimestamp,
  detectFormat,
  parseBuffer,
  parseCsv,
  parseSyslogLine,
  parseCefLine,
  parseTextLine,
  splitCsvLine,
  flattenObject,
  pad
};
