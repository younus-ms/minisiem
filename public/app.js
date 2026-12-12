/* MiniSIEM UI core: state, API client, helpers, charts, router, live alerts. */
(function () {
  'use strict';

  const state = {
    lang: 'ar',
    csrf: '',
    version: '',
    sound: { enabled: true, minSeverity: 'high' },
    audioOn: false,
    view: 'dashboard',
    counts: null,
    live: false
  };

  const $ = (sel, root) => (root || document).querySelector(sel);

  function t(key, vars) {
    return window.I18N.t(state.lang, key, vars);
  }

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const key of Object.keys(attrs)) {
        const val = attrs[key];
        if (val === undefined || val === null || val === false) continue;
        if (key === 'class') node.className = val;
        else if (key === 'text') node.textContent = val;
        else if (key === 'html') node.innerHTML = val; // only for trusted static markup
        else if (key === 'dataset') Object.assign(node.dataset, val);
        else if (key.startsWith('on') && typeof val === 'function') node.addEventListener(key.slice(2), val);
        else if (key === 'style' && typeof val === 'object') Object.assign(node.style, val);
        else node.setAttribute(key, val);
      }
    }
    if (children !== undefined && children !== null) {
      const list = Array.isArray(children) ? children : [children];
      for (const child of list) {
        if (child === null || child === undefined || child === false) continue;
        node.appendChild(typeof child === 'string' || typeof child === 'number' ? document.createTextNode(String(child)) : child);
      }
    }
    return node;
  }

  const svgNS = 'http://www.w3.org/2000/svg';
  function svg(tag, attrs) {
    const node = document.createElementNS(svgNS, tag);
    if (attrs) {
      for (const key of Object.keys(attrs)) {
        if (attrs[key] === undefined || attrs[key] === null) continue;
        node.setAttribute(key, attrs[key]);
      }
    }
    return node;
  }

  function fmtTime(iso, withDate) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    const p = (n) => String(n).padStart(2, '0');
    const time = p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
    if (withDate === false) return time;
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + time;
  }

  function fmtNum(n) {
    if (n === undefined || n === null) return '0';
    return Number(n).toLocaleString(state.lang === 'ar' ? 'en-US' : 'en-US');
  }

  function toast(message, bad) {
    const node = $('#toast');
    node.textContent = message;
    node.className = 'toast' + (bad ? ' bad' : '');
    node.hidden = false;
    clearTimeout(toast._timer);
    toast._timer = setTimeout(() => {
      node.hidden = true;
    }, 3600);
  }

  async function api(path, opts) {
    const options = Object.assign({ method: 'GET', headers: {} }, opts || {});
    options.headers = Object.assign({}, options.headers);
    if (options.body && typeof options.body !== 'string' && !(options.body instanceof FormData)) {
      options.headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(options.body);
    }
    if (options.method !== 'GET' && options.method !== 'HEAD') {
      options.headers['X-CSRF-Token'] = state.csrf;
    }
    options.credentials = 'same-origin';
    const res = await fetch(path, options);
    if (res.status === 401) {
      showLogin();
      throw new Error('unauthenticated');
    }
    const text = await res.text();
    let data = {};
    if (text) {
      try {
        data = JSON.parse(text);
      } catch (_) {
        data = { raw: text };
      }
    }
    if (!res.ok) {
      const err = new Error((data && data.error) || 'http_' + res.status);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function setLang(lang, persist) {
    state.lang = lang === 'en' ? 'en' : 'ar';
    document.documentElement.lang = state.lang;
    document.documentElement.dir = state.lang === 'ar' ? 'rtl' : 'ltr';
    window.I18N.applyI18n(state.lang);
    if (persist) localStorage.setItem(window.I18N.KEY, state.lang);
    const title = $('#view-title');
    if (title) title.textContent = t(state.view);
    renderNav();
    updateSoundButton();
    setConn(state.live);
    if (!$('#app').hidden) route(state.view);
  }

  function severityBadge(sev) {
    return el('span', { class: 'sev ' + sev, text: t(sev) });
  }

  function statusPill(status) {
    return el('span', { class: 'pill ' + status, text: t(status) });
  }

  // ---------------- login / boot ----------------

  function showLogin() {
    $('#app').hidden = true;
    $('#login').hidden = false;
    setTimeout(() => $('#token-input').focus(), 50);
  }

  async function boot() {
    const saved = window.I18N.detect();
    setLang(saved || 'ar', false);
    try {
      const data = await api('/api/bootstrap');
      state.csrf = data.csrf;
      state.version = data.version;
      state.sound = data.sound || state.sound;
      state.counts = data.counts;
      if (!saved) setLang(data.lang || 'ar', false);
      startApp();
    } catch (err) {
      if (err.message !== 'unauthenticated') {
        showLogin();
        $('#login-error').textContent = t('error');
        $('#login-error').hidden = false;
      }
    }
  }

  async function doLogin(evt) {
    evt.preventDefault();
    const token = $('#token-input').value.trim();
    const errorBox = $('#login-error');
    errorBox.hidden = true;
    try {
      const res = await fetch('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify({ token })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (data.error === 'locked') errorBox.textContent = t('locked', { s: data.retryAfterSeconds || 60 });
        else if (data.attemptsLeft !== undefined) errorBox.textContent = t('wrongToken') + ' ' + t('attemptsLeft', { n: data.attemptsLeft });
        else errorBox.textContent = t('wrongToken');
        errorBox.hidden = false;
        return;
      }
      state.csrf = data.csrf;
      state.version = data.version;
      $('#token-input').value = '';
      const bootData = await api('/api/bootstrap');
      state.sound = bootData.sound || state.sound;
      startApp();
    } catch (err) {
      errorBox.textContent = t('error');
      errorBox.hidden = false;
    }
  }

  function startApp() {
    $('#login').hidden = true;
    $('#app').hidden = false;
    $('#version-label').textContent = 'v' + (state.version || '');
    renderNav();
    updateSoundButton();
    connectStream();
    route(location.hash ? location.hash.slice(1) : 'dashboard');
  }

  // ---------------- navigation ----------------

  const NAV = [
    ['dashboard', 'dashboard'],
    ['events', 'events'],
    ['alerts', 'alerts'],
    ['rules', 'rules'],
    ['ingest', 'ingest'],
    ['investigate', 'investigate'],
    ['settings', 'settings'],
    ['audit', 'audit']
  ];

  function renderNav() {
    const nav = $('#nav');
    if (!nav) return;
    nav.textContent = '';
    for (const [view, key] of NAV) {
      const badge = view === 'alerts' && state.counts && state.counts.alerts && state.counts.alerts.openTotal ? el('span', { class: 'badge-count', text: String(state.counts.alerts.openTotal) }) : null;
      const btn = el('button', {
        class: state.view === view ? 'active' : '',
        type: 'button',
        onclick: () => {
          location.hash = view;
          route(view);
        }
      }, [el('span', { class: 'label', text: t(key) }), badge]);
      nav.appendChild(btn);
    }
  }

  function route(view) {
    state.view = view || 'dashboard';
    location.hash = state.view;
    $('#view-title').textContent = t(state.view);
    renderNav();
    const container = $('#view');
    container.textContent = '';
    const fn = window.VIEWS && window.VIEWS[state.view];
    if (!fn) {
      container.appendChild(el('div', { class: 'card', text: t('error') }));
      return;
    }
    Promise.resolve(fn(container, { api, el, t, fmtTime, fmtNum, state, toast, svg, severityBadge, statusPill, openDrawer, closeDrawer, setCounts }))
      .catch((err) => {
        if (err.message === 'unauthenticated') return;
        container.appendChild(el('div', { class: 'card' }, [el('p', { class: 'error', text: t('error') + ': ' + err.message })]));
      });
  }

  function setCounts(counts) {
    state.counts = Object.assign({}, state.counts || {}, counts || {});
    renderNav();
  }

  // ---------------- drawer ----------------

  function openDrawer(title, content) {
    $('#drawer-title').textContent = title;
    const body = $('#drawer-body');
    body.textContent = '';
    body.appendChild(content);
    $('#drawer').hidden = false;
  }

  function closeDrawer() {
    $('#drawer').hidden = true;
  }

  // ---------------- live alerts + sound ----------------

  let audioCtx = null;

  function updateSoundButton() {
    const btn = $('#sound-btn');
    if (!btn) return;
    btn.textContent = (state.audioOn ? '🔊' : '🔈') + ' ' + (state.sound.enabled ? t('soundOn') : t('soundOff'));
    btn.title = state.audioOn ? '' : t('soundNeedsClick');
  }

  function beep(critical) {
    if (!state.sound.enabled || !state.audioOn || !audioCtx) return;
    const now = audioCtx.currentTime;
    const osc = audioCtx.createOscillator();
    const gain = audioCtx.createGain();
    osc.connect(gain);
    gain.connect(audioCtx.destination);
    if (critical) {
      osc.type = 'sawtooth';
      osc.frequency.setValueAtTime(880, now);
      osc.frequency.linearRampToValueAtTime(520, now + 0.25);
      osc.frequency.linearRampToValueAtTime(880, now + 0.5);
      gain.gain.setValueAtTime(0.09, now);
      gain.gain.exponentialRampToValueAtTime(0.001, now + 0.9);
      osc.start(now);
      osc.stop(now + 0.95);
    } else {
      osc.type = 'sine';
      osc.frequency.setValueAtTime(660, now);
      gain.gain.setValueAtTime(0.06, now);
      gain.gain.exponentialRampToValueAtTime(0.001, now + 0.35);
      osc.start(now);
      osc.stop(now + 0.4);
    }
  }

  const SEV_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

  function connectStream() {
    if (typeof EventSource === 'undefined') return;
    const es = new EventSource('/api/stream');
    es.addEventListener('alert', (evt) => {
      let data = {};
      try {
        data = JSON.parse(evt.data);
      } catch (_) {
        return;
      }
      if ((SEV_RANK[data.severity] || 0) >= (SEV_RANK[state.sound.minSeverity] || 3)) beep(data.severity === 'critical');
      if (state.counts && state.counts.alerts) state.counts.alerts.openTotal = (state.counts.alerts.openTotal || 0) + 1;
      renderNav();
      if (state.view === 'dashboard' || state.view === 'alerts') route(state.view);
    });
    es.onopen = () => setConn(true);
    es.onerror = () => setConn(false);
  }

  function setConn(ok) {
    state.live = ok;
    const dot = $('#conn-dot');
    const label = $('#conn-label');
    if (dot) dot.className = 'dot ' + (ok ? 'on' : 'off');
    if (label) label.textContent = ok ? t('connLive') : t('connLost');
  }

  // ---------------- charts ----------------

  function barChart(series, opts) {
    const options = opts || {};
    const width = options.width || 640;
    const height = options.height || 160;
    const pad = { top: 10, right: 6, bottom: 18, left: 26 };
    const innerW = width - pad.left - pad.right;
    const innerH = height - pad.top - pad.bottom;
    const max = Math.max(1, ...series.map((d) => Math.max(d.events, d.failures)));
    const bw = innerW / Math.max(1, series.length);
    const root = svg('svg', { viewBox: '0 0 ' + width + ' ' + height, class: 'chart', preserveAspectRatio: 'none' });

    for (let i = 0; i <= 3; i++) {
      const y = pad.top + (innerH / 3) * i;
      root.appendChild(svg('line', { x1: pad.left, x2: width - pad.right, y1: y, y2: y, stroke: '#23334e', 'stroke-width': '0.7' }));
      const val = Math.round(max - (max / 3) * i);
      const label = svg('text', { x: pad.left - 4, y: y + 3, fill: '#6b7f9e', 'font-size': '8', 'text-anchor': 'end' });
      label.textContent = String(val);
      root.appendChild(label);
    }

    series.forEach((d, i) => {
      const x = pad.left + i * bw;
      const h1 = (d.events / max) * innerH;
      const h2 = (d.failures / max) * innerH;
      root.appendChild(svg('rect', { x: x + bw * 0.15, y: pad.top + innerH - h1, width: bw * 0.7, height: Math.max(0, h1), fill: 'rgba(59,130,246,.55)', rx: 1 }));
      root.appendChild(svg('rect', { x: x + bw * 0.15, y: pad.top + innerH - h2, width: bw * 0.7, height: Math.max(0, h2), fill: 'rgba(244,63,94,.75)', rx: 1 }));
    });

    const step = Math.max(1, Math.ceil(series.length / 8));
    series.forEach((d, i) => {
      if (i % step) return;
      const label = svg('text', { x: pad.left + i * bw + bw / 2, y: height - 4, fill: '#6b7f9e', 'font-size': '8', 'text-anchor': 'middle' });
      label.textContent = fmtTime(d.t).slice(11, 16);
      root.appendChild(label);
    });
    return root;
  }

  function donut(parts, size) {
    const s = size || 140;
    const radius = s / 2 - 10;
    const circ = 2 * Math.PI * radius;
    const root = svg('svg', { viewBox: '0 0 ' + s + ' ' + s, width: s, height: s, class: 'chart donut' });
    const total = parts.reduce((a, p) => a + p.value, 0) || 1;
    let offset = 0;
    for (const part of parts) {
      const len = (part.value / total) * circ;
      const circle = svg('circle', {
        cx: s / 2,
        cy: s / 2,
        r: radius,
        fill: 'none',
        stroke: part.color,
        'stroke-width': '14',
        'stroke-dasharray': len + ' ' + (circ - len),
        'stroke-dashoffset': -offset,
        transform: 'rotate(-90 ' + s / 2 + ' ' + s / 2 + ')'
      });
      root.appendChild(circle);
      offset += len;
    }
    const label = svg('text', { x: s / 2, y: s / 2 + 4, fill: '#e6eefb', 'font-size': '16', 'text-anchor': 'middle', 'font-weight': '700' });
    label.textContent = String(parts.reduce((a, p) => a + p.value, 0));
    root.appendChild(label);
    return root;
  }

  function barList(items, maxItems) {
    const wrap = el('div', { class: 'bars' });
    const list = (items || []).slice(0, maxItems || 6);
    if (!list.length) return el('p', { class: 'muted small', text: t('none') });
    const max = Math.max(1, ...list.map((i) => i.count));
    for (const item of list) {
      wrap.appendChild(
        el('div', { class: 'bar-row' }, [
          el('span', { class: 'mono trunc', text: String(item.value), title: String(item.value) }),
          el('span', { class: 'bar-track' }, [el('span', { class: 'bar-fill', style: { width: Math.max(3, (item.count / max) * 100) + '%' } })]),
          el('span', { class: 'muted tiny', text: fmtNum(item.count) })
        ])
      );
    }
    return wrap;
  }

  function heatmap(heat) {
    const wrap = el('div');
    const grid = el('div', { class: 'heat' });
    let max = 1;
    heat.forEach((row) => row.forEach((v) => (max = Math.max(max, v))));
    const days = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
    heat.forEach((row, di) => {
      row.forEach((v, hi) => {
        const alpha = v === 0 ? 0 : 0.12 + 0.85 * (v / max);
        const cell = el('div', {
          class: 'heat-cell',
          title: days[di] + ' ' + String(hi).padStart(2, '0') + ':00 — ' + v,
          style: { background: v === 0 ? '#16243a' : 'rgba(34,211,238,' + alpha.toFixed(2) + ')' }
        });
        grid.appendChild(cell);
      });
    });
    wrap.appendChild(grid);
    const labels = el('div', { class: 'heat-labels' });
    for (let h = 0; h <= 21; h += 3) labels.appendChild(el('span', { text: String(h).padStart(2, '0') }));
    wrap.appendChild(labels);
    return wrap;
  }

  // ---------------- table helper ----------------

  function dataTable(columns, rows, opts) {
    const options = opts || {};
    const wrap = el('div', { class: 'table-wrap' });
    if (!rows.length) {
      wrap.appendChild(el('div', { class: 'empty', text: options.emptyText || t('none') }));
      return wrap;
    }
    const table = el('table');
    const thead = el('thead');
    const tr = el('tr');
    for (const col of columns) tr.appendChild(el('th', { text: typeof col.label === 'function' ? col.label() : col.label }));
    thead.appendChild(tr);
    table.appendChild(thead);
    const tbody = el('tbody');
    for (const row of rows) {
      const line = el('tr', { class: options.onRow ? 'clickable' : '' });
      for (const col of columns) {
        const td = el('td', { class: col.class || '' });
        const value = col.render ? col.render(row) : row[col.key];
        if (value === null || value === undefined) td.textContent = '—';
        else if (typeof value === 'string' || typeof value === 'number') td.textContent = String(value);
        else td.appendChild(value);
        line.appendChild(td);
      }
      if (options.onRow) line.addEventListener('click', () => options.onRow(row));
      tbody.appendChild(line);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
    return wrap;
  }

  // ---------------- wire up ----------------

  document.addEventListener('DOMContentLoaded', () => {
    $('#login-form').addEventListener('submit', doLogin);
    $('#login-lang').addEventListener('click', () => setLang(state.lang === 'ar' ? 'en' : 'ar', true));
    $('#lang-btn').addEventListener('click', async () => {
      const next = state.lang === 'ar' ? 'en' : 'ar';
      setLang(next, true);
      try {
        await api('/api/settings', { method: 'POST', body: { language: next } });
      } catch (_) { /* the UI already switched */ }
    });
    $('#sound-btn').addEventListener('click', () => {
      if (!audioCtx) {
        const Ctx = window.AudioContext || window.webkitAudioContext;
        if (Ctx) audioCtx = new Ctx();
      }
      if (audioCtx && audioCtx.state === 'suspended') audioCtx.resume();
      state.audioOn = !state.audioOn;
      updateSoundButton();
      if (state.audioOn) beep(false);
    });
    $('#logout-btn').addEventListener('click', async () => {
      try {
        await api('/api/logout', { method: 'POST', body: {} });
      } catch (_) { /* ignore */ }
      showLogin();
    });
    $('#drawer-close').addEventListener('click', closeDrawer);
    $('#drawer').addEventListener('click', (evt) => {
      if (evt.target.id === 'drawer') closeDrawer();
    });
    document.addEventListener('keydown', (evt) => {
      if (evt.key === 'Escape') closeDrawer();
    });
    window.addEventListener('hashchange', () => {
      const view = location.hash.slice(1);
      if (view && view !== state.view && $('#app').hidden === false) route(view);
    });
    boot();
  });

  window.APP = { state, api, el, t, fmtTime, fmtNum, toast, svg, severityBadge, statusPill, openDrawer, closeDrawer, dataTable, barChart, donut, barList, heatmap, setLang, route, setCounts };
})();
