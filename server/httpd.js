'use strict';
// HTTP layer: security headers, static files, request body limits, multipart
// upload parsing, session + CSRF checks.

const http = require('http');
const fs = require('fs');
const path = require('path');
const { readBody, nowIso } = require('./util');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8'
};

const SECURITY_HEADERS = {
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'geolocation=(), camera=(), microphone=(), payment=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin'
};

class HttpServer {
  constructor(deps) {
    this.config = deps.config;
    this.auth = deps.auth;
    this.api = deps.api;
    this.log = deps.log || function () {};
    this.publicDir = deps.publicDir || path.join(__dirname, '..', 'public');
    this.server = null;
    this.rate = new Map();
    this.startTime = nowIso();
    this.sockets = new Set();
  }

  start() {
    return new Promise((resolve, reject) => {
      this.server = http.createServer((req, res) => {
        this.handle(req, res).catch((err) => {
          this.log('http error: ' + err.message);
          if (!res.headersSent) this.sendJson(res, 500, { error: 'internal' });
          else res.end();
        });
      });
      this.server.keepAliveTimeout = 30000;
      this.server.headersTimeout = 40000;
      this.server.on('connection', (socket) => {
        this.sockets.add(socket);
        socket.on('close', () => this.sockets.delete(socket));
      });
      this.server.on('error', reject);
      this.server.listen(this.config.port, this.config.host, () => resolve(this.server.address()));
    });
  }

  async stop() {
    for (const socket of this.sockets) {
      try {
        socket.destroy();
      } catch (_) { /* ignore */ }
    }
    if (!this.server) return;
    await new Promise((resolve) => this.server.close(() => resolve()));
  }

  clientIp(req) {
    // The tool binds to localhost by default; X-Forwarded-For is only trusted
    // when the operator explicitly sets MINISIEM_TRUST_PROXY=1 (for a tunnel).
    if (process.env.MINISIEM_TRUST_PROXY === '1' && req.headers['x-forwarded-for']) {
      return String(req.headers['x-forwarded-for']).split(',')[0].trim();
    }
    return (req.socket && req.socket.remoteAddress) || 'unknown';
  }

  allow(ip) {
    const now = Date.now();
    const entry = this.rate.get(ip) || { count: 0, window: now };
    if (now - entry.window > 60000) {
      entry.count = 0;
      entry.window = now;
    }
    entry.count++;
    this.rate.set(ip, entry);
    if (this.rate.size > 2000) this.rate.clear();
    return entry.count <= 600; // 600 requests per minute per IP
  }

  async handle(req, res) {
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.setHeader(k, v);
    res.setHeader('X-MiniSIEM-Version', this.config.version);

    let url;
    try {
      url = new URL(req.url, 'http://' + (req.headers.host || 'localhost'));
    } catch (_) {
      return this.sendJson(res, 400, { error: 'bad url' });
    }
    let pathname;
    try {
      pathname = decodeURIComponent(url.pathname);
    } catch (_) {
      return this.sendJson(res, 400, { error: 'bad path' });
    }
    if (pathname.indexOf('\0') !== -1 || pathname.indexOf('..') !== -1) {
      return this.sendJson(res, 400, { error: 'bad path' });
    }

    const ip = this.clientIp(req);
    if (!this.allow(ip)) {
      res.setHeader('Retry-After', '60');
      return this.sendJson(res, 429, { error: 'rate_limited' });
    }

    if (pathname === '/api/health') {
      return this.sendJson(res, 200, { ok: true, version: this.config.version, uptime: process.uptime() });
    }

    if (pathname.startsWith('/api/')) {
      return this.handleApi(req, res, url, pathname, ip);
    }

    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.setHeader('Allow', 'GET, HEAD');
      return this.sendJson(res, 405, { error: 'method_not_allowed' });
    }
    return this.serveStatic(req, res, pathname);
  }

  async handleApi(req, res, url, pathname, ip) {
    const method = req.method;
    const isWrite = method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE';

    // Reject cross-site state changes outright. Browsers always send Origin
    // on cross-origin POSTs, so a mismatched Origin means a forged request.
    if (isWrite && req.headers.origin) {
      const allowed = ['http://' + this.config.host + ':' + this.config.port, 'http://localhost:' + this.config.port, 'http://127.0.0.1:' + this.config.port];
      if (allowed.indexOf(req.headers.origin) === -1) {
        return this.sendJson(res, 403, { error: 'bad_origin' });
      }
    }

    const session = this.auth.sessionFromCookie(req.headers.cookie);
    const maxBytes = this.config.maxUploadMb * 1024 * 1024;

    // Public endpoints.
    if (pathname === '/api/login' && method === 'POST') {
      const body = await this.readJson(req, 64 * 1024);
      const result = this.auth.login(body && body.token, ip);
      if (!result.ok) {
        const status = result.error === 'locked' ? 429 : 401;
        if (result.retryAfterSeconds) res.setHeader('Retry-After', String(result.retryAfterSeconds));
        return this.sendJson(res, status, {
          error: result.error,
          attemptsLeft: result.attemptsLeft,
          retryAfterSeconds: result.retryAfterSeconds || 0
        });
      }
      const cookie = 'msid=' + result.session.id + '; HttpOnly; SameSite=Strict; Path=/; Max-Age=' + this.config.sessionMaxHours * 3600;
      res.setHeader('Set-Cookie', cookie);
      return this.sendJson(res, 200, { ok: true, csrf: result.session.csrf, lang: this.config.language, version: this.config.version });
    }

    if (pathname === '/api/ingest' && method === 'POST') {
      if (!this.auth.apiKeyOk(req.headers['x-api-key'])) {
        return this.sendJson(res, 401, { error: 'bad_api_key' });
      }
      const raw = await readBody(req, maxBytes).catch(() => null);
      if (raw === null) return this.sendJson(res, 413, { error: 'body_too_large' });
      return this.api.handleIngest(req, res, url, raw.toString('utf8'), {
        source: url.searchParams.get('source') || 'api',
        format: url.searchParams.get('format') || 'auto',
        filename: url.searchParams.get('filename') || null
      });
    }

    if (!session) {
      return this.sendJson(res, 401, { error: 'unauthenticated' });
    }

    if (isWrite && pathname !== '/api/logout') {
      const csrf = req.headers['x-csrf-token'];
      if (!csrf || csrf !== session.csrf) {
        return this.sendJson(res, 403, { error: 'bad_csrf' });
      }
    }

    const ctx = {
      session,
      ip,
      url,
      pathname,
      method,
      now: nowIso()
    };

    if (pathname === '/api/upload' && method === 'POST') {
      const raw = await readBody(req, maxBytes).catch((err) => ({ error: err }));
      if (raw && raw.error) {
        const code = raw.error.code === 'BODY_TOO_LARGE' ? 413 : 400;
        return this.sendJson(res, code, { error: raw.error.code === 'BODY_TOO_LARGE' ? 'file_too_large' : 'upload_failed' });
      }
      const contentType = req.headers['content-type'] || '';
      const boundaryMatch = contentType.match(/boundary=(?:"([^"]+)"|([^;]+))/i);
      if (!boundaryMatch) return this.sendJson(res, 400, { error: 'multipart_required' });
      const boundary = boundaryMatch[1] || boundaryMatch[2];
      const parts = parseMultipart(raw, boundary);
      const filePart = parts.find((p) => p.filename);
      if (!filePart) return this.sendJson(res, 400, { error: 'no_file' });
      const formatPart = parts.find((p) => p.name === 'format');
      const sourcePart = parts.find((p) => p.name === 'source');
      return this.api.handleIngest(req, res, url, filePart.data.toString('utf8'), {
        source: (sourcePart && sourcePart.data.toString('utf8').trim()) || 'upload',
        format: (formatPart && formatPart.data.toString('utf8').trim()) || 'auto',
        filename: filePart.filename,
        dedupeFile: true
      });
    }

    if (pathname === '/api/stream' && method === 'GET') {
      return this.api.handleStream(req, res, ctx);
    }

    let body = null;
    if (isWrite) {
      body = await this.readJson(req, 2 * 1024 * 1024);
    }
    ctx.body = body || {};
    return this.api.handle(req, res, ctx);
  }

  async readJson(req, limit) {
    const raw = await readBody(req, limit).catch(() => Buffer.alloc(0));
    if (!raw.length) return {};
    try {
      return JSON.parse(raw.toString('utf8'));
    } catch (_) {
      return {};
    }
  }

  serveStatic(req, res, pathname) {
    let rel = pathname === '/' ? '/index.html' : pathname;
    const file = path.normalize(path.join(this.publicDir, rel));
    if (!file.startsWith(this.publicDir)) {
      return this.sendJson(res, 403, { error: 'forbidden' });
    }
    const ext = path.extname(file).toLowerCase();
    if (!MIME[ext]) return this.sendJson(res, 404, { error: 'not_found' });
    fs.readFile(file, (err, data) => {
      if (err) return this.sendJson(res, 404, { error: 'not_found' });
      res.setHeader('Content-Type', MIME[ext]);
      res.setHeader('Cache-Control', ext === '.html' ? 'no-store' : 'no-cache');
      res.setHeader('Content-Length', data.length);
      if (req.method === 'HEAD') return res.end();
      res.end(data);
    });
  }

  sendJson(res, status, obj) {
    const payload = JSON.stringify(obj);
    res.statusCode = status;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Length', Buffer.byteLength(payload));
    res.end(payload);
  }
}

function parseMultipart(buffer, boundary) {
  const parts = [];
  const delim = Buffer.from('--' + boundary);
  let index = buffer.indexOf(delim);
  while (index !== -1) {
    const start = index + delim.length;
    const next = buffer.indexOf(delim, start);
    if (next === -1) break;
    let chunk = buffer.slice(start, next);
    // Trim the CRLF after the boundary and before the next one.
    if (chunk.slice(0, 2).toString() === '\r\n') chunk = chunk.slice(2);
    if (chunk.slice(-2).toString() === '\r\n') chunk = chunk.slice(0, -2);
    const headerEnd = chunk.indexOf('\r\n\r\n');
    if (headerEnd !== -1) {
      const headerText = chunk.slice(0, headerEnd).toString('utf8');
      const data = chunk.slice(headerEnd + 4);
      const nameMatch = headerText.match(/name="([^"]*)"/i);
      const fileMatch = headerText.match(/filename="([^"]*)"/i);
      parts.push({
        name: nameMatch ? nameMatch[1] : '',
        filename: fileMatch ? fileMatch[1] : null,
        headers: headerText,
        data
      });
    }
    index = next;
  }
  return parts;
}

module.exports = { HttpServer, parseMultipart, SECURITY_HEADERS };
