'use strict';
// Detection rules: defaults, matcher, and the streaming engine.
//
// Rule kinds
//   threshold : N matching events inside a window, optionally counting a
//               distinct field (that is how password spraying is expressed).
//   pattern   : one matching event is enough (with a cooldown per group).
//   sequence  : N failures followed by a success inside a window.
//
// `match` is an object of field -> condition. All fields must match (AND).
// A condition can be:
//   "login"            exact value (case-insensitive for strings)
//   ["a","b"]          any of these
//   {"regex":"..."}    regular expression (case-insensitive)
//   {"contains":".."}  substring
//   {"in":[...]}       any of these
//   {"not_in":[...]}   none of these
//   {"gte":n,"lte":n}  numeric range
//   {"outside_hours":[7,19]}  true when the event hour is outside the range
//   {"exists":true}    field present / absent
// Pseudo-fields: hour (server local hour), hour_utc, weekday (0=Sunday).

const fs = require('fs');
const { dataPaths } = require('./config');

const DEFAULT_RULES = [
  {
    id: 'brute_force_user',
    name: { en: 'Brute force against one account', ar: 'تخمين كلمة السر على حساب واحد' },
    description: {
      en: 'Five or more failed logins for the same user inside 5 minutes.',
      ar: 'خمس محاولات دخول فاشلة أو أكثر لنفس المستخدم خلال ٥ دقائق.'
    },
    enabled: true,
    kind: 'threshold',
    severity: 'high',
    mitre: ['T1110.001'],
    match: { action: ['login'], outcome: ['failure'] },
    group_by: ['user'],
    window_seconds: 300,
    threshold: 5,
    cooldown_seconds: 600
  },
  {
    id: 'brute_force_ip',
    name: { en: 'Brute force from one IP', ar: 'تخمين كلمة السر من IP واحد' },
    description: {
      en: 'Ten or more failed logins from the same source IP inside 5 minutes.',
      ar: 'عشر محاولات دخول فاشلة أو أكثر من نفس الـ IP خلال ٥ دقائق.'
    },
    enabled: true,
    kind: 'threshold',
    severity: 'high',
    mitre: ['T1110.001'],
    match: { action: ['login'], outcome: ['failure'] },
    group_by: ['src_ip'],
    window_seconds: 300,
    threshold: 10,
    cooldown_seconds: 600
  },
  {
    id: 'password_spraying',
    name: { en: 'Password spraying', ar: 'رش كلمات السر على عدة حسابات' },
    description: {
      en: 'One source IP failing against six or more different users inside 10 minutes.',
      ar: 'نفس الـ IP بيفشل على ٦ مستخدمين مختلفين أو أكثر خلال ١٠ دقائق.'
    },
    enabled: true,
    kind: 'threshold',
    severity: 'high',
    mitre: ['T1110.003'],
    match: { action: ['login'], outcome: ['failure'] },
    group_by: ['src_ip'],
    distinct_field: 'user',
    distinct_threshold: 6,
    window_seconds: 600,
    cooldown_seconds: 900
  },
  {
    id: 'login_after_failures',
    name: { en: 'Successful login after repeated failures', ar: 'دخول ناجح بعد فشل متكرر' },
    description: {
      en: 'A success for the same user after three or more failures inside 10 minutes: possible account takeover.',
      ar: 'دخول ناجح لنفس المستخدم بعد ٣ محاولات فاشلة أو أكثر خلال ١٠ دقائق: احتمال استيلاء على الحساب.'
    },
    enabled: true,
    kind: 'sequence',
    severity: 'critical',
    mitre: ['T1078', 'T1110'],
    sequence: {
      fail_match: { action: ['login'], outcome: ['failure'] },
      success_match: { action: ['login'], outcome: ['success'] },
      min_failures: 3,
      window_seconds: 600
    },
    group_by: ['user'],
    cooldown_seconds: 900
  },
  {
    id: 'card_guessing',
    name: { en: 'Recharge card guessing', ar: 'تخمين أكواد كروت الشحن' },
    description: {
      en: 'Five or more failed card redemptions for the same user or IP inside 10 minutes.',
      ar: 'خمس محاولات فاشلة أو أكثر لصرف كارت شحن لنفس المستخدم أو الـ IP خلال ١٠ دقائق.'
    },
    enabled: true,
    kind: 'threshold',
    severity: 'high',
    mitre: ['T1110'],
    match: { action: ['card_redeem', 'card_guess'], outcome: ['failure'] },
    group_by: ['user'],
    window_seconds: 600,
    threshold: 5,
    cooldown_seconds: 600
  },
  {
    id: 'admin_off_hours',
    name: { en: 'Admin activity outside working hours', ar: 'نشاط أدمن خارج ساعات العمل' },
    description: {
      en: 'An admin account logging in or changing something outside 07:00-19:00 local time.',
      ar: 'حساب أدمن بيدخل أو بيغيّر حاجة خارج ٧ صباحاً - ٧ مساءً بتوقيت السيرفر.'
    },
    enabled: true,
    kind: 'pattern',
    severity: 'medium',
    mitre: ['T1078'],
    match: {
      user: { regex: '^(admin|administrator|root|sa|sysadmin|superuser)$' },
      hour: { outside_hours: [7, 19] },
      action: ['login', 'privilege_change', 'delete', 'config', 'export']
    },
    cooldown_seconds: 1800
  },
  {
    id: 'privilege_change',
    name: { en: 'Privilege or role change', ar: 'تغيير صلاحيات أو دور' },
    description: {
      en: 'Any role, permission or admin-group change. Always worth a look.',
      ar: 'أي تغيير في الدور أو الصلاحيات أو مجموعة الأدمن. يستاهل مراجعة دايماً.'
    },
    enabled: true,
    kind: 'pattern',
    severity: 'high',
    mitre: ['T1098'],
    match: { action: ['privilege_change'] },
    cooldown_seconds: 300
  },
  {
    id: 'bulk_export',
    name: { en: 'Bulk export or print', ar: 'تصدير أو طبع بالجملة' },
    description: {
      en: 'Three or more exports by the same user inside 5 minutes.',
      ar: '٣ عمليات تصدير أو أكثر لنفس المستخدم خلال ٥ دقائق.'
    },
    enabled: true,
    kind: 'threshold',
    severity: 'medium',
    mitre: ['T1567', 'T1020'],
    match: { action: ['export', 'print'], outcome: ['success', 'unknown'] },
    group_by: ['user'],
    window_seconds: 300,
    threshold: 3,
    cooldown_seconds: 600
  },
  {
    id: 'malware_detected',
    name: { en: 'Malware or antivirus hit', ar: 'كشف فيروس أو إنذار أنتي فيرس' },
    description: {
      en: 'The log itself says malware, or the event is critical severity.',
      ar: 'اللوج نفسه بيقول فيروس، أو الحدث بدرجة حرج.'
    },
    enabled: true,
    kind: 'pattern',
    severity: 'critical',
    mitre: ['T1204', 'T1486'],
    match: { action: ['malware'] },
    cooldown_seconds: 120
  },
  {
    id: 'port_scan',
    name: { en: 'Port scan', ar: 'مسح منافذ' },
    description: {
      en: 'One source IP touching twenty different destination ports inside 60 seconds.',
      ar: 'نفس الـ IP بيلمس ٢٠ منفذ مختلف خلال ٦٠ ثانية.'
    },
    enabled: true,
    kind: 'threshold',
    severity: 'high',
    mitre: ['T1046'],
    match: { action: ['network', 'firewall', 'scan'], dest_port: { exists: true } },
    group_by: ['src_ip'],
    distinct_field: 'dest_port',
    distinct_threshold: 20,
    window_seconds: 60,
    cooldown_seconds: 600
  },
  {
    id: 'firewall_deny_burst',
    name: { en: 'Firewall deny burst', ar: 'رفض متكرر من الفايروول' },
    description: {
      en: 'Thirty blocked connections from one IP inside 60 seconds.',
      ar: '٣٠ اتصال مرفوض من نفس الـ IP خلال ٦٠ ثانية.'
    },
    enabled: true,
    kind: 'threshold',
    severity: 'medium',
    mitre: ['T1595'],
    match: { action: ['firewall'], outcome: ['failure', 'unknown'] },
    group_by: ['src_ip'],
    window_seconds: 60,
    threshold: 30,
    cooldown_seconds: 600
  },
  {
    id: 'encoded_powershell',
    name: { en: 'Encoded PowerShell command', ar: 'أمر PowerShell مشفّر' },
    description: {
      en: 'A PowerShell process started with an encoded or base64 command.',
      ar: 'تشغيل PowerShell بأمر مشفّر أو base64.'
    },
    enabled: true,
    kind: 'pattern',
    severity: 'high',
    mitre: ['T1059.001', 'T1027'],
    match: { message: { regex: '(powershell|pwsh)[^\\n]{0,80}(-enc|-encodedcommand|frombase64string|downloadstring)' } },
    cooldown_seconds: 300
  },
  {
    id: 'data_exfil_volume',
    name: { en: 'Large outbound transfer', ar: 'نقل بيانات خارج كبير' },
    description: {
      en: 'A single event reporting 100 MB or more transferred out.',
      ar: 'حدث واحد بيقول إن ١٠٠ ميجا أو أكثر اتنقلت للخارج.'
    },
    enabled: true,
    kind: 'pattern',
    severity: 'high',
    mitre: ['T1041'],
    match: { bytes: { gte: 100000000 } },
    cooldown_seconds: 300
  },
  {
    id: 'account_lockout',
    name: { en: 'Account lockout', ar: 'قفل حساب' },
    description: {
      en: 'Three lockouts for the same account inside 10 minutes.',
      ar: '٣ عمليات قفل لنفس الحساب خلال ١٠ دقائق.'
    },
    enabled: true,
    kind: 'threshold',
    severity: 'medium',
    mitre: ['T1531'],
    match: { message: { regex: '(locked out|account locked|lockout|تم قفل)' } },
    group_by: ['user'],
    window_seconds: 600,
    threshold: 3,
    cooldown_seconds: 900
  },
  {
    id: 'after_hours_bulk_export',
    name: { en: 'Export outside working hours', ar: 'تصدير بيانات خارج ساعات العمل' },
    description: {
      en: 'An export or download outside 07:00-19:00 local time.',
      ar: 'تصدير أو تنزيل بيانات خارج ٧ صباحاً - ٧ مساءً بتوقيت السيرفر.'
    },
    enabled: true,
    kind: 'pattern',
    severity: 'high',
    mitre: ['T1567'],
    match: { action: ['export'], hour: { outside_hours: [7, 19] } },
    cooldown_seconds: 600
  }
];

function fieldValue(evt, field) {
  if (field === 'hour') {
    return new Date(evt.ts).getHours();
  }
  if (field === 'hour_utc') return new Date(evt.ts).getUTCHours();
  if (field === 'weekday') return new Date(evt.ts).getDay();
  if (field === 'severity_rank') return { info: 0, low: 1, medium: 2, high: 3, critical: 4 }[evt.severity] || 0;
  if (field in evt) return evt[field];
  if (evt.fields && field in evt.fields) return evt.fields[field];
  return undefined;
}

function testCondition(value, cond) {
  if (cond === null || cond === undefined) return true;
  if (Array.isArray(cond)) {
    return cond.some((c) => testCondition(value, c));
  }
  if (typeof cond === 'object') {
    if ('regex' in cond) {
      if (value === undefined || value === null) return false;
      try {
        // Bounded input keeps a bad pattern from scanning a huge string.
        return new RegExp(cond.regex, 'i').test(String(value).slice(0, 4000));
      } catch (_) {
        return false;
      }
    }
    if ('contains' in cond) return value !== undefined && String(value).toLowerCase().indexOf(String(cond.contains).toLowerCase()) !== -1;
    if ('in' in cond) return cond.in.map(String).indexOf(String(value)) !== -1;
    if ('not_in' in cond) return cond.not_in.map(String).indexOf(String(value)) === -1;
    if ('exists' in cond) {
      const present = value !== undefined && value !== null && value !== '';
      return cond.exists ? present : !present;
    }
    if ('outside_hours' in cond) {
      const [start, end] = cond.outside_hours;
      const h = Number(value);
      if (!Number.isFinite(h)) return false;
      const inside = start <= end ? h >= start && h < end : h >= start || h < end;
      return !inside;
    }
    let ok = true;
    if ('gte' in cond) ok = ok && Number(value) >= Number(cond.gte);
    if ('lte' in cond) ok = ok && Number(value) <= Number(cond.lte);
    if ('gt' in cond) ok = ok && Number(value) > Number(cond.gt);
    if ('lt' in cond) ok = ok && Number(value) < Number(cond.lt);
    return ok;
  }
  if (value === undefined || value === null) return false;
  if (typeof value === 'string' && typeof cond === 'string') return value.toLowerCase() === cond.toLowerCase();
  return String(value) === String(cond);
}

function matchEvent(evt, match) {
  if (!match) return false;
  for (const field of Object.keys(match)) {
    if (!testCondition(fieldValue(evt, field), match[field])) return false;
  }
  return true;
}

class RuleEngine {
  constructor(rules, handlers) {
    this.rules = rules || [];
    this.windows = new Map();
    this.lastFired = new Map();
    this.maxWindowSeconds = 3600;
    this.recomputeLimits();
  }

  setRules(rules) {
    this.rules = rules || [];
    this.windows.clear();
    this.recomputeLimits();
  }

  recomputeLimits() {
    let max = 60;
    for (const rule of this.rules) {
      max = Math.max(max, rule.window_seconds || 0, (rule.sequence && rule.sequence.window_seconds) || 0);
    }
    this.maxWindowSeconds = Math.min(max, 24 * 3600);
  }

  groupKey(rule, evt) {
    const fields = rule.group_by && rule.group_by.length ? rule.group_by : ['_all'];
    return rule.id + '|' + fields.map((f) => String(fieldValue(evt, f) === undefined ? '' : fieldValue(evt, f))).join('|');
  }

  entityFor(rule, evt) {
    const entity = { user: null, ip: null, host: null, label: '' };
    for (const field of rule.group_by || []) {
      const v = fieldValue(evt, field);
      if (!v) continue;
      if (field === 'user') entity.user = String(v);
      else if (field === 'src_ip' || field === 'ip') entity.ip = String(v);
      else if (field === 'host') entity.host = String(v);
      else entity.label = String(v);
    }
    if (!entity.user && !entity.ip && !entity.host) {
      if (evt.user) entity.user = evt.user;
      else if (evt.src_ip) entity.ip = evt.src_ip;
    }
    return entity;
  }

  prune(key, windowSeconds, nowMs) {
    const list = this.windows.get(key);
    if (!list) return null;
    const cutoff = nowMs - windowSeconds * 1000;
    while (list.length && list[0].t < cutoff) list.shift();
    if (!list.length) {
      this.windows.delete(key);
      return null;
    }
    return list;
  }

  process(evt) {
    const alerts = [];
    const nowMs = new Date(evt.ts).getTime() || Date.now();

    for (const rule of this.rules) {
      if (!rule.enabled) continue;
      try {
        if (rule.kind === 'pattern') {
          if (matchEvent(evt, rule.match)) {
            const key = this.groupKey(rule, evt);
            if (this.cooled(rule, key, nowMs)) {
              alerts.push(this.makeAlert(rule, evt, 1, [evt.id], {}));
            }
          }
        } else if (rule.kind === 'threshold') {
          if (!matchEvent(evt, rule.match)) continue;
          const key = this.groupKey(rule, evt);
          const list = this.windows.get(key) || [];
          const entry = { t: nowMs, id: evt.id, distinct: null };
          if (rule.distinct_field) entry.distinct = String(fieldValue(evt, rule.distinct_field));
          list.push(entry);
          this.windows.set(key, list);
          const live = this.prune(key, rule.window_seconds, nowMs);
          if (!live) continue;
          let count = live.length;
          let distinctCount = 0;
          if (rule.distinct_field) {
            distinctCount = new Set(live.map((e) => e.distinct)).size;
            count = distinctCount;
          }
          const limit = rule.distinct_field ? rule.distinct_threshold || rule.threshold || 1 : rule.threshold || 1;
          if (count >= limit && this.cooled(rule, key, nowMs)) {
            const evidence = live.slice(-20).map((e) => e.id);
            alerts.push(this.makeAlert(rule, evt, count, evidence, { distinct: distinctCount, window: rule.window_seconds }));
          }
        } else if (rule.kind === 'sequence') {
          const seq = rule.sequence || {};
          const key = 'seq|' + this.groupKey(rule, evt);
          const list = this.windows.get(key) || [];
          if (matchEvent(evt, seq.fail_match)) {
            list.push({ t: nowMs, id: evt.id, fail: true });
            this.windows.set(key, list);
            this.prune(key, seq.window_seconds || 600, nowMs);
          } else if (matchEvent(evt, seq.success_match)) {
            const live = this.prune(key, seq.window_seconds || 600, nowMs) || [];
            const failures = live.filter((e) => e.fail);
            if (failures.length >= (seq.min_failures || 3) && this.cooled(rule, key, nowMs)) {
              const evidence = failures.slice(-20).map((e) => e.id).concat([evt.id]);
              alerts.push(this.makeAlert(rule, evt, failures.length, evidence, { failures: failures.length }));
            }
            this.windows.set(key, []);
          }
        }
      } catch (_) {
        // One malformed rule must never stop the pipeline.
      }
    }
    return alerts;
  }

  cooled(rule, key, nowMs) {
    const cooldown = (rule.cooldown_seconds || 300) * 1000;
    const last = this.lastFired.get(key) || 0;
    if (nowMs - last < cooldown) return false;
    this.lastFired.set(key, nowMs);
    return true;
  }

  makeAlert(rule, evt, count, evidence, extra) {
    return {
      rule_id: rule.id,
      rule_name: rule.name || { en: rule.id, ar: rule.id },
      rule_description: rule.description || { en: '', ar: '' },
      severity: rule.severity || 'medium',
      mitre: rule.mitre || [],
      kind: rule.kind,
      entity: this.entityFor(rule, evt),
      count,
      evidence,
      ts: evt.ts,
      details: extra || {}
    };
  }

  windowSize() {
    let total = 0;
    for (const list of this.windows.values()) total += list.length;
    return total;
  }
}

function loadRules(paths) {
  const p = paths || dataPaths();
  if (fs.existsSync(p.rules)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(p.rules, 'utf8'));
      if (Array.isArray(parsed) && parsed.length) return parsed;
    } catch (_) {
      try {
        fs.copyFileSync(p.rules, p.rules + '.broken-' + Date.now());
      } catch (_) { /* ignore */ }
    }
  }
  saveRules(DEFAULT_RULES, p);
  return JSON.parse(JSON.stringify(DEFAULT_RULES));
}

function saveRules(rules, paths) {
  const p = paths || dataPaths();
  fs.writeFileSync(p.rules, JSON.stringify(rules, null, 2), 'utf8');
  return rules;
}

function validateRule(rule) {
  const errors = [];
  if (!rule || typeof rule !== 'object') return ['rule must be an object'];
  if (!rule.id || !/^[a-z0-9_\-]{2,64}$/.test(String(rule.id))) errors.push('id must be 2-64 chars: a-z 0-9 _ -');
  if (!rule.name || typeof rule.name !== 'object') errors.push('name {en,ar} is required');
  if (['threshold', 'pattern', 'sequence'].indexOf(rule.kind) === -1) errors.push('kind must be threshold, pattern or sequence');
  if (['info', 'low', 'medium', 'high', 'critical'].indexOf(rule.severity) === -1) errors.push('severity is invalid');
  if (rule.kind === 'threshold') {
    if (!rule.match || typeof rule.match !== 'object') errors.push('threshold rules need a match object');
    if (!(rule.threshold > 0) && !(rule.distinct_threshold > 0)) errors.push('threshold rules need threshold or distinct_threshold');
  }
  if (rule.kind === 'pattern' && (!rule.match || typeof rule.match !== 'object')) errors.push('pattern rules need a match object');
  if (rule.kind === 'sequence' && (!rule.sequence || !rule.sequence.fail_match || !rule.sequence.success_match)) {
    errors.push('sequence rules need sequence.fail_match and sequence.success_match');
  }
  if (rule.window_seconds !== undefined && !(rule.window_seconds > 0 && rule.window_seconds <= 86400)) errors.push('window_seconds must be 1..86400');
  return errors;
}

module.exports = { RuleEngine, DEFAULT_RULES, loadRules, saveRules, validateRule, matchEvent, testCondition, fieldValue };
