'use strict';
// Demo scenario with timestamps relative to "now", so a fresh install shows a
// live dashboard and every built-in rule has something to fire on.

function buildDemo(nowMs) {
  const now = nowMs || Date.now();
  const at = (minutesAgo, secondsAgo) => new Date(now - minutesAgo * 60000 - (secondsAgo || 0) * 1000).toISOString();
  const rows = [];
  const push = (o) => rows.push(Object.assign({ source: 'demo-auth', host: 'srv-auth-01' }, o));

  // 1. Brute force then success (brute_force_user + login_after_failures).
  for (let i = 0; i < 6; i++) {
    push({ ts: at(352, i * 5), user: 'ahmed', src_ip: '10.0.0.5', action: 'login', outcome: 'failure', severity: 'low', message: 'Invalid password for user ahmed' });
  }
  push({ ts: at(348), user: 'ahmed', src_ip: '10.0.0.5', action: 'login', outcome: 'success', severity: 'low', message: 'User ahmed logged in' });

  // 2. Password spraying from one IP (password_spraying + anomaly shared IP).
  const victims = ['omar', 'hala', 'youssef', 'nada', 'karim', 'salma', 'tarek', 'rana'];
  victims.forEach((user, i) => {
    push({ ts: at(300, i * 4), user, src_ip: '10.0.0.9', action: 'login', outcome: 'failure', severity: 'low', message: 'Invalid password for user ' + user });
  });

  // 3. Port scan.
  for (let i = 0; i < 24; i++) {
    push({ ts: at(250, i), source: 'demo-fw', host: 'fw-01', src_ip: '10.0.0.9', dest_ip: '10.0.0.20', dest_port: 21 + i, action: 'network', outcome: 'failure', severity: 'info', message: 'Connection attempt to port ' + (21 + i) + ' blocked' });
  }

  // 4. Bulk export + after-hours export.
  for (let i = 0; i < 4; i++) {
    push({ ts: at(185, i * 6), source: 'demo-app', host: 'app-01', user: 'sara', action: 'export', outcome: 'success', severity: 'medium', message: 'Exported trainee list (rows=' + (1200 + i * 150) + ')' });
  }

  // 5. Privilege change and admin work.
  push({ ts: at(140), source: 'demo-app', host: 'app-01', user: 'admin', action: 'privilege_change', outcome: 'success', severity: 'high', message: 'Role changed to admin for user khaled' });
  push({ ts: at(132), source: 'demo-app', host: 'app-01', user: 'admin', action: 'login', outcome: 'success', severity: 'low', message: 'Admin logged in' });

  // 6. Card guessing.
  for (let i = 0; i < 4; i++) {
    push({ ts: at(70, i * 3), source: 'demo-cards', host: 'app-02', user: 'mona', src_ip: '10.0.0.31', action: 'card_redeem', outcome: 'failure', severity: 'low', message: 'Invalid recharge card code' });
  }

  // 7. Malware, encoded PowerShell, large transfer.
  push({ ts: at(40), source: 'demo-edr', host: 'ws-14', user: 'omar', action: 'malware', outcome: 'failure', severity: 'critical', message: 'Trojan.Win32.Agent detected and quarantined', mitre: 'T1204' });
  push({ ts: at(34), source: 'demo-edr', host: 'ws-14', user: 'omar', action: 'process', outcome: 'success', severity: 'high', message: 'powershell.exe -nop -w hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA' });
  push({ ts: at(26), source: 'demo-fw', host: 'fw-01', user: 'omar', src_ip: '10.0.0.14', dest_ip: '203.0.113.50', action: 'network', outcome: 'success', severity: 'high', message: 'Outbound transfer completed', bytes: 190000000 });

  // 8. Ordinary traffic so the dashboard is not all red.
  for (let i = 0; i < 30; i++) {
    push({ ts: at(330 - i * 11), source: 'demo-app', host: 'app-01', user: 'nour', action: 'read', outcome: 'success', severity: 'info', message: 'Viewed trainer profile #' + (100 + i) });
  }

  return rows.map((r) => JSON.stringify(r)).join('\n') + '\n';
}

module.exports = { buildDemo };
