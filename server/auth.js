'use strict';
// Access control: single shared token, in-memory sessions, CSRF token per
// session, and lockout after repeated wrong tokens.

const { randomToken, safeEqual, nowIso } = require('./util');

class Auth {
  constructor(config, audit) {
    this.config = config;
    this.audit = audit;
    this.sessions = new Map(); // token -> {created, lastSeen, csrf, ip}
    this.attempts = new Map(); // ip -> {count, first, blockedUntil}
    this.global = { count: 0, first: 0, blockedUntil: 0 };
  }

  setToken(token) {
    this.config.token = token;
    this.sessions.clear();
  }

  blockedFor(ip) {
    const now = Date.now();
    const entry = this.attempts.get(ip);
    const globalWait = this.global.blockedUntil > now ? this.global.blockedUntil - now : 0;
    const ipWait = entry && entry.blockedUntil > now ? entry.blockedUntil - now : 0;
    return Math.max(globalWait, ipWait);
  }

  registerFailure(ip) {
    const now = Date.now();
    const windowMs = this.config.lockout.windowMinutes * 60000;
    const blockMs = this.config.lockout.blockMinutes * 60000;
    const entry = this.attempts.get(ip) || { count: 0, first: now, blockedUntil: 0 };
    if (now - entry.first > windowMs) {
      entry.count = 0;
      entry.first = now;
    }
    entry.count++;
    if (entry.count >= this.config.lockout.maxAttempts) {
      entry.blockedUntil = now + blockMs;
      entry.count = 0;
      entry.first = now;
    }
    this.attempts.set(ip, entry);

    if (now - this.global.first > windowMs) {
      this.global.count = 0;
      this.global.first = now;
    }
    this.global.count++;
    // The global counter is deliberately looser than the per-IP one so a
    // shared office IP cannot lock the only admin out with 5 typos.
    if (this.global.count >= this.config.lockout.maxAttempts * 3) {
      this.global.blockedUntil = now + blockMs;
      this.global.count = 0;
    }
    this.cleanup();
  }

  cleanup() {
    const now = Date.now();
    if (this.attempts.size < 500) return;
    for (const [ip, entry] of this.attempts) {
      if (entry.blockedUntil < now && now - entry.first > 3600000) this.attempts.delete(ip);
    }
  }

  login(token, ip) {
    const wait = this.blockedFor(ip);
    if (wait > 0) {
      return { ok: false, error: 'locked', retryAfterSeconds: Math.ceil(wait / 1000) };
    }
    if (!token || !safeEqual(token, this.config.token)) {
      this.registerFailure(ip);
      if (this.audit) this.audit.write('unknown', 'login_failed', 'ip=' + ip);
      return { ok: false, error: 'invalid', attemptsLeft: this.attemptsLeft(ip) };
    }
    const session = {
      id: randomToken(32),
      csrf: randomToken(24),
      created: nowIso(),
      lastSeen: Date.now(),
      ip
    };
    this.sessions.set(session.id, session);
    if (this.audit) this.audit.write('admin', 'login', 'ip=' + ip);
    return { ok: true, session };
  }

  attemptsLeft(ip) {
    const entry = this.attempts.get(ip);
    if (!entry) return this.config.lockout.maxAttempts - 1;
    return Math.max(0, this.config.lockout.maxAttempts - entry.count);
  }

  sessionFromCookie(cookieHeader) {
    if (!cookieHeader) return null;
    const cookies = parseCookies(cookieHeader);
    const id = cookies.msid;
    if (!id) return null;
    const session = this.sessions.get(id);
    if (!session) return null;
    const now = Date.now();
    const idleMs = this.config.sessionIdleMinutes * 60000;
    const maxMs = this.config.sessionMaxHours * 3600000;
    if (now - session.lastSeen > idleMs || now - new Date(session.created).getTime() > maxMs) {
      this.sessions.delete(id);
      return null;
    }
    session.lastSeen = now;
    return session;
  }

  logout(sessionId) {
    this.sessions.delete(sessionId);
  }

  apiKeyOk(headerValue) {
    return !!headerValue && safeEqual(headerValue, this.config.token);
  }

  prune() {
    const now = Date.now();
    const idleMs = this.config.sessionIdleMinutes * 60000;
    const maxMs = this.config.sessionMaxHours * 3600000;
    for (const [id, s] of this.sessions) {
      if (now - s.lastSeen > idleMs || now - new Date(s.created).getTime() > maxMs) this.sessions.delete(id);
    }
  }

  rotate() {
    const token = randomToken(32);
    this.setToken(token);
    return token;
  }

  activeSessions() {
    return this.sessions.size;
  }
}

function parseCookies(header) {
  const out = {};
  for (const part of String(header).split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) out[key] = decodeURIComponent(val);
  }
  return out;
}

module.exports = { Auth, parseCookies };
