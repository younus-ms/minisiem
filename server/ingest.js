'use strict';
// Ingest pipeline shared by upload, API and the watched inbox folder.

const fs = require('fs');
const path = require('path');
const { parseBuffer } = require('./parsers');
const { normalizeEvent } = require('./normalize');
const { nowIso, sha256, truncate } = require('./util');

class Ingestor {
  constructor(deps) {
    this.config = deps.config;
    this.store = deps.store;
    this.engine = deps.engine;
    this.anomaly = deps.anomaly;
    this.alerts = deps.alerts;
    this.audit = deps.audit;
    this.log = deps.log || function () {};
  }

  // buffer: Buffer|string, opts: {filename, sourceHint, format, dedupeFile}
  ingestBuffer(buffer, opts) {
    const options = opts || {};
    const text = Buffer.isBuffer(buffer) ? buffer.toString('utf8') : String(buffer || '');
    if (!text.trim()) {
      return { format: 'empty', accepted: 0, alerts: 0, errors: ['empty input'], skipped: 0 };
    }
    const result = {
      format: 'text',
      accepted: 0,
      skipped: 0,
      alerts: 0,
      alertIds: [],
      errors: [],
      filename: options.filename || null
    };

    if (options.dedupeFile) {
      const hash = sha256(text);
      if (this.store.hasIngestedFile(hash)) {
        result.skipped = 1;
        result.duplicate = true;
        result.format = 'duplicate';
        return result;
      }
      result.fileHash = hash;
    }

    const parsed = parseBuffer(text, { filename: options.filename, format: options.format || 'auto', reference: new Date() });
    result.format = parsed.format;
    result.errors = parsed.errors.slice(0, 20);
    if (!parsed.records.length) {
      result.errors.push('no records parsed');
      return result;
    }

    const events = [];
    const receivedAt = nowIso();
    for (const rec of parsed.records) {
      try {
        const evt = normalizeEvent(rec, {
          receivedAt,
          reference: new Date(),
          sourceHint: options.sourceHint,
          source: options.sourceHint
        });
        events.push(evt);
      } catch (err) {
        if (result.errors.length < 20) result.errors.push('normalize: ' + err.message);
      }
    }

    const stored = this.store.addEvents(events);
    result.accepted = stored.length;

    for (const evt of stored) {
      let produced = [];
      try {
        produced = this.engine.process(evt) || [];
      } catch (err) {
        if (result.errors.length < 20) result.errors.push('rule: ' + err.message);
      }
      try {
        this.anomaly.process(evt);
      } catch (err) {
        if (result.errors.length < 20) result.errors.push('anomaly: ' + err.message);
      }
      for (const raw of produced) {
        const { alert, isNew } = this.alerts.create(raw);
        result.alertIds.push(alert.id);
        if (isNew) result.alerts++;
      }
    }

    if (options.dedupeFile && result.fileHash) {
      this.store.markIngestedFile(result.fileHash, {
        name: options.filename || 'upload',
        at: nowIso(),
        events: result.accepted,
        format: result.format
      });
      this.store.saveIngestedIndex();
    }

    if (this.audit) {
      this.audit.write('admin', 'ingest', JSON.stringify({ file: options.filename || 'api', format: result.format, events: result.accepted, alerts: result.alerts }));
    }
    return result;
  }

  // Watched folder: pick up new files, ingest, move them to processed/.
  scanInbox(paths) {
    const out = { files: 0, events: 0, alerts: 0, errors: [] };
    let entries = [];
    try {
      entries = fs.readdirSync(paths.inbox, { withFileTypes: true });
    } catch (err) {
      out.errors.push(err.message);
      return out;
    }
    for (const entry of entries) {
      if (!entry.isFile()) continue;
      const full = path.join(paths.inbox, entry.name);
      let stat;
      try {
        stat = fs.statSync(full);
      } catch (_) {
        continue;
      }
      // Give a writer a moment to finish the file.
      if (Date.now() - stat.mtimeMs < 1000) continue;
      if (stat.size === 0) continue;
      if (stat.size > this.config.maxUploadMb * 1024 * 1024) {
        out.errors.push(entry.name + ': larger than the upload limit');
        continue;
      }
      let buffer;
      try {
        buffer = fs.readFileSync(full);
      } catch (err) {
        out.errors.push(entry.name + ': ' + err.message);
        continue;
      }
      const result = this.ingestBuffer(buffer, { filename: entry.name, dedupeFile: true });
      out.files++;
      out.events += result.accepted;
      out.alerts += result.alerts;
      if (result.errors && result.errors.length) out.errors.push(entry.name + ': ' + result.errors[0]);
      try {
        const stamp = new Date().toISOString().replace(/[:.]/g, '-');
        fs.renameSync(full, path.join(paths.inboxDone, stamp + '__' + entry.name.replace(/[^\w.\-]/g, '_')));
      } catch (err) {
        out.errors.push('move: ' + err.message);
      }
    }
    return out;
  }
}

function sanitizeFilename(name) {
  const base = path.basename(String(name || 'upload.log')).replace(/[^\w.\-() ]/g, '_');
  return truncate(base, 120) || 'upload.log';
}

module.exports = { Ingestor, sanitizeFilename };
