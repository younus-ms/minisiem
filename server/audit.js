'use strict';
// Tamper-evident audit log for the tool itself: every entry carries the hash
// of the previous one, so a deleted or edited line breaks the chain.

const fs = require('fs');
const { nowIso, sha256 } = require('./util');
const { dataPaths } = require('./config');

class AuditLog {
  constructor() {
    this.paths = dataPaths();
    this.lastHash = '0'.repeat(64);
    this.count = 0;
    this.load();
  }

  load() {
    if (!fs.existsSync(this.paths.audit)) return;
    let text = '';
    try {
      text = fs.readFileSync(this.paths.audit, 'utf8');
    } catch (_) {
      return;
    }
    const lines = text.split('\n').filter((l) => l.trim());
    for (const line of lines) {
      try {
        const rec = JSON.parse(line);
        if (rec.hash) {
          this.lastHash = rec.hash;
          this.count++;
        }
      } catch (_) { /* ignore */ }
    }
  }

  write(actor, action, detail) {
    const entry = {
      n: this.count + 1,
      ts: nowIso(),
      actor: actor || 'system',
      action: action || 'event',
      detail: detail || '',
      prev: this.lastHash
    };
    entry.hash = sha256([entry.n, entry.ts, entry.actor, entry.action, entry.detail, entry.prev].join('|'));
    this.lastHash = entry.hash;
    this.count = entry.n;
    try {
      fs.appendFileSync(this.paths.audit, JSON.stringify(entry) + '\n', 'utf8');
    } catch (_) { /* ignore */ }
    return entry;
  }

  recent(limit) {
    const max = Math.max(1, Math.min(1000, limit || 100));
    if (!fs.existsSync(this.paths.audit)) return [];
    let text = '';
    try {
      text = fs.readFileSync(this.paths.audit, 'utf8');
    } catch (_) {
      return [];
    }
    const lines = text.split('\n').filter((l) => l.trim());
    const out = [];
    for (let i = lines.length - 1; i >= 0 && out.length < max; i--) {
      try {
        out.push(JSON.parse(lines[i]));
      } catch (_) { /* skip */ }
    }
    return out;
  }

  verify() {
    if (!fs.existsSync(this.paths.audit)) return { ok: true, entries: 0, broken: [] };
    let text = '';
    try {
      text = fs.readFileSync(this.paths.audit, 'utf8');
    } catch (err) {
      return { ok: false, entries: 0, broken: [{ line: 0, reason: err.message }] };
    }
    const lines = text.split('\n').filter((l) => l.trim());
    const broken = [];
    let prev = '0'.repeat(64);
    let n = 0;
    for (let i = 0; i < lines.length; i++) {
      let rec;
      try {
        rec = JSON.parse(lines[i]);
      } catch (err) {
        broken.push({ line: i + 1, reason: 'not JSON' });
        continue;
      }
      n++;
      const expect = sha256([rec.n, rec.ts, rec.actor, rec.action, rec.detail, rec.prev].join('|'));
      if (rec.prev !== prev) broken.push({ line: i + 1, reason: 'previous hash mismatch' });
      if (rec.hash !== expect) broken.push({ line: i + 1, reason: 'entry hash mismatch' });
      prev = rec.hash;
    }
    return { ok: broken.length === 0, entries: n, broken: broken.slice(0, 20) };
  }
}

module.exports = { AuditLog };
