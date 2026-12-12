'use strict';
// Entry point: wires the pieces together, prints the access banner, watches
// the inbox folder and shuts down cleanly.

const path = require('path');
const fs = require('fs');
const configModule = require('./config');
const { Store } = require('./store');
const { RuleEngine, loadRules } = require('./rules');
const { AnomalyEngine } = require('./anomaly');
const { AlertManager } = require('./alerts');
const { AuditLog } = require('./audit');
const { Auth } = require('./auth');
const { Notifier } = require('./notify');
const { Ingestor } = require('./ingest');
const { HttpServer } = require('./httpd');
const { createApi } = require('./api');

function createSystem(options) {
  const opts = options || {};
  const config = configModule.load();
  if (opts.port) config.port = opts.port;
  const paths = configModule.ensureDirs();
  const log = opts.log || ((msg) => console.log('[minisiem] ' + msg));

  const store = new Store(config).init();
  const audit = new AuditLog();
  const alerts = new AlertManager(config, store);
  const rules = loadRules(paths);
  const engine = new RuleEngine(rules);
  const anomaly = new AnomalyEngine(config, (raw) => alerts.create(raw));
  const auth = new Auth(config, audit);
  const notifier = new Notifier({ config, alerts, log });
  const ingestor = new Ingestor({ config, store, engine, anomaly, alerts, audit, log });
  const api = createApi({ config, store, alerts, auth, engine, anomaly, notifier, audit, ingestor, log });
  const httpd = new HttpServer({ config, auth, api, log, publicDir: path.join(__dirname, '..', 'public') });

  return { config, paths, store, audit, alerts, rules, engine, anomaly, auth, notifier, ingestor, api, httpd, log };
}

async function start(options) {
  const opts = options || {};
  const system = createSystem(opts);
  const { config, paths, store, engine, anomaly, alerts, audit, notifier, ingestor, httpd, log } = system;

  const address = await httpd.start();
  notifier.start();

  // Watched inbox folder.
  const inboxTimer = setInterval(() => {
    try {
      const result = ingestor.scanInbox(paths);
      if (result.files) log('inbox: ' + result.files + ' file(s), ' + result.events + ' event(s), ' + result.alerts + ' alert(s)');
    } catch (err) {
      log('inbox scan failed: ' + err.message);
    }
  }, Math.max(1, config.inboxPollSeconds) * 1000);
  if (inboxTimer.unref) inboxTimer.unref();

  // Periodic persistence of learned baselines and risk scores.
  const saveTimer = setInterval(() => {
    anomaly.save();
    store.saveRisk();
  }, 30000);
  if (saveTimer.unref) saveTimer.unref();

  const shutdown = async (signal, exit) => {
    log('shutting down (' + signal + ')...');
    clearInterval(inboxTimer);
    clearInterval(saveTimer);
    notifier.stop();
    system.api.close();
    await httpd.stop();
    await store.flush();
    anomaly.save();
    audit.write('system', 'shutdown', signal);
    if (exit) process.exit(0);
  };

  if (!opts.noHandlers) {
    process.on('SIGINT', () => shutdown('SIGINT', true));
    process.on('SIGTERM', () => shutdown('SIGTERM', true));
  }

  const url = 'http://' + (config.host === '0.0.0.0' ? 'localhost' : config.host) + ':' + config.port;
  if (!opts.quiet) {
    const line = '='.repeat(64);
    console.log('');
    console.log(line);
    console.log(' MiniSIEM v' + config.version + '  -  SOC log analysis');
    console.log(' محلل اللوجز للـ SOC');
    console.log(line);
    console.log(' 1) افتح المتصفح على:  ' + url);
    console.log('    Open in your browser: ' + url);
    console.log('');
    console.log(' 2) التوكن (الصقه في صفحة الدخول):');
    console.log('    Token (paste it on the login page):');
    console.log('');
    console.log('    ' + config.token);
    console.log('');
    console.log(' 3) البيانات في: ' + paths.root);
    console.log('    Data folder: ' + paths.root);
    console.log(line);
    console.log(' للإيقاف: Ctrl+C   |   To stop: Ctrl+C');
    console.log('');
  }

  return { system, url, address, close: async () => shutdown('close', false) };
}

if (require.main === module) {
  start().catch((err) => {
    if (err && err.code === 'EADDRINUSE') {
      console.error('\nالمنفذ ' + (process.env.PORT || '') + ' مشغول. غيّر المنفذ من data/config.json أو شغّل:');
      console.error('set MINISIEM_PORT=8099 && node server/main.js\n');
      console.error('Port in use. Change "port" in data/config.json or set MINISIEM_PORT.');
    } else {
      console.error('MiniSIEM failed to start: ' + (err && err.stack ? err.stack : err));
    }
    process.exit(1);
  });
}

module.exports = { start, createSystem };
