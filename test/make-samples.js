'use strict';
// Generates the sample log files used by the tests and by the "load a demo
// scenario" button. Deterministic: same bytes on every run.

const fs = require('fs');
const path = require('path');

const OUT = path.join(__dirname, 'samples');
const BASE = Date.UTC(2026, 11, 11, 20, 0, 0); // fixed: 2026-12-11 20:00:00Z

function ts(seconds) {
  return new Date(BASE + seconds * 1000).toISOString();
}

function jsonl() {
  const rows = [];
  const push = (o) => rows.push(Object.assign({ source: 'auth-gateway', host: 'srv-auth-01' }, o));

  // Brute force: 6 failures then a success for ahmed from 10.0.0.5.
  for (let i = 0; i < 6; i++) {
    push({ ts: ts(i * 4), user: 'ahmed', src_ip: '10.0.0.5', action: 'login', outcome: 'failure', severity: 'low', message: 'Invalid password for user ahmed' });
  }
  push({ ts: ts(30), user: 'ahmed', src_ip: '10.0.0.5', action: 'login', outcome: 'success', severity: 'low', message: 'User ahmed logged in' });

  // Password spraying: one IP, 8 different users.
  const victims = ['omar', 'hala', 'youssef', 'nada', 'karim', 'salma', 'tarek', 'rana'];
  victims.forEach((user, i) => {
    push({ ts: ts(60 + i * 3), user, src_ip: '10.0.0.9', action: 'login', outcome: 'failure', severity: 'low', message: 'Invalid password for user ' + user });
  });

  // Port scan: 25 distinct destination ports from one IP.
  for (let i = 0; i < 25; i++) {
    push({
      ts: ts(120 + i),
      source: 'fw-edge',
      host: 'fw-01',
      src_ip: '10.0.0.9',
      dest_ip: '10.0.0.20',
      dest_port: 20 + i,
      action: 'network',
      outcome: 'failure',
      severity: 'info',
      message: 'Connection attempt to port ' + (20 + i) + ' blocked'
    });
  }

  // Bulk export by one user.
  for (let i = 0; i < 4; i++) {
    push({ ts: ts(180 + i * 5), source: 'trainer-platform', host: 'app-01', user: 'sara', action: 'export', outcome: 'success', severity: 'medium', message: 'Exported trainee list (rows=' + (1200 + i * 100) + ')' });
  }

  // Privilege change and off-hours admin work.
  push({ ts: ts(200), source: 'trainer-platform', host: 'app-01', user: 'admin', action: 'privilege_change', outcome: 'success', severity: 'high', message: 'Role changed to admin for user khaled' });
  push({ ts: ts(210), source: 'trainer-platform', host: 'app-01', user: 'admin', action: 'login', outcome: 'success', severity: 'low', message: 'Admin logged in' });

  // Card guessing.
  for (let i = 0; i < 3; i++) {
    push({ ts: ts(220 + i * 2), source: 'card-generator', host: 'app-02', user: 'mona', src_ip: '10.0.0.31', action: 'card_redeem', outcome: 'failure', severity: 'low', message: 'Invalid recharge card code' });
  }

  // Malware hit and an encoded PowerShell command.
  push({ ts: ts(240), source: 'edr', host: 'ws-14', user: 'omar', action: 'malware', outcome: 'failure', severity: 'critical', message: 'Trojan.Win32.Agent detected and quarantined', mitre: 'T1204' });
  push({ ts: ts(250), source: 'edr', host: 'ws-14', user: 'omar', action: 'process', outcome: 'success', severity: 'high', message: 'powershell.exe -nop -w hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA' });

  // Large outbound transfer.
  push({ ts: ts(260), source: 'fw-edge', host: 'fw-01', user: 'omar', src_ip: '10.0.0.14', dest_ip: '203.0.113.50', action: 'network', outcome: 'success', severity: 'high', message: 'Outbound transfer completed', bytes: 180000000 });

  // Noise: ordinary reads.
  for (let i = 0; i < 12; i++) {
    push({ ts: ts(270 + i * 5), source: 'trainer-platform', host: 'app-01', user: 'nour', action: 'read', outcome: 'success', severity: 'info', message: 'Viewed trainer profile #' + (100 + i) });
  }

  return rows.map((r) => JSON.stringify(r)).join('\n') + '\n';
}

function syslog() {
  const lines = [];
  for (let i = 0; i < 6; i++) {
    const d = new Date(BASE + i * 3 * 1000);
    const stamp = d.toUTCString().slice(8, 11) + ' ' + String(d.getUTCDate()).padStart(2, ' ') + ' ' + d.toISOString().slice(11, 19);
    lines.push('<' + 38 + '>' + stamp + ' srv-auth-01 sshd[2211]: Failed password for root from 203.0.113.7 port 51' + (100 + i) + ' ssh2');
  }
  const d = new Date(BASE + 40 * 1000);
  const stamp = d.toUTCString().slice(8, 11) + ' ' + String(d.getUTCDate()).padStart(2, ' ') + ' ' + d.toISOString().slice(11, 19);
  lines.push('<' + 34 + '>' + stamp + ' srv-auth-01 sshd[2211]: Accepted password for root from 203.0.113.7 port 51500 ssh2');
  lines.push('<' + 30 + '>' + stamp + ' srv-auth-01 sudo: pam_unix(sudo:session): session opened for user root by (uid=0)');
  return lines.join('\n') + '\n';
}

function csv() {
  const rows = ['ts,host,user,src_ip,action,outcome,severity,message,source'];
  const add = (o) =>
    rows.push([o.ts, o.host, o.user || '', o.src_ip || '', o.action, o.outcome, o.severity, '"' + o.message.replace(/"/g, '""') + '"', o.source].join(','));
  for (let i = 0; i < 5; i++) {
    add({ ts: ts(300 + i * 6), host: 'app-01', user: 'mona', src_ip: '10.0.0.31', action: 'card_redeem', outcome: 'failure', severity: 'low', message: 'Invalid recharge card code, attempt ' + (i + 1), source: 'card-generator' });
  }
  add({ ts: ts(340), host: 'app-01', user: 'mona', src_ip: '10.0.0.31', action: 'card_redeem', outcome: 'success', severity: 'low', message: 'Card redeemed successfully', source: 'card-generator' });
  return rows.join('\n') + '\n';
}

function text() {
  const lines = [];
  for (let i = 0; i < 4; i++) {
    lines.push('ts=' + ts(400 + i * 2) + ' source=remote-support host=pc-07 user=guest action=login outcome=failure severity=low msg="Wrong session PIN" src_ip=10.0.0.44');
  }
  lines.push('ts=' + ts(420) + ' source=remote-support host=pc-07 user=guest action=export outcome=success severity=medium msg="Exported session log"');
  return lines.join('\n') + '\n';
}

function main() {
  fs.mkdirSync(OUT, { recursive: true });
  fs.writeFileSync(path.join(OUT, 'attack-simulation.jsonl'), jsonl(), 'utf8');
  fs.writeFileSync(path.join(OUT, 'linux-auth.log'), syslog(), 'utf8');
  fs.writeFileSync(path.join(OUT, 'card-events.csv'), csv(), 'utf8');
  fs.writeFileSync(path.join(OUT, 'remote-support.log'), text(), 'utf8');
  console.log('samples written to ' + OUT);
}

if (require.main === module) main();
module.exports = { jsonl, syslog, csv, text, OUT };
