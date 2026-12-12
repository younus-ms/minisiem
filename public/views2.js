/* MiniSIEM views: rules, ingest, investigate, settings, audit. */
(function () {
  'use strict';
  const VIEWS = (window.VIEWS = window.VIEWS || {});
  const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

  function H() {
    return window.APP;
  }

  // -------------------------------------------------------------------- rules

  VIEWS.rules = async function (container, ctx) {
    const A = H();
    const { api, el, t, severityBadge, dataTable, openDrawer, toast } = A;
    const head = el('div', { class: 'card' });
    const slot = el('div');
    container.appendChild(head);
    container.appendChild(slot);

    head.appendChild(
      el('div', { class: 'section-title' }, [
        el('div', {}, [el('h3', { text: t('rules') }), el('p', { class: 'muted small', text: t('ruleHelp') })]),
        el('div', { class: 'chips' }, [
          el('button', { class: 'btn small', type: 'button', text: t('addRule'), onclick: () => editRule(null) }),
          el('button', {
            class: 'btn small ghost',
            type: 'button',
            text: t('resetRules'),
            onclick: async () => {
              if (!confirm(t('resetConfirm'))) return;
              await api('/api/rules/reset', { method: 'POST', body: {} });
              toast(t('saved'));
              load();
            }
          })
        ])
      ])
    );

    async function load() {
      const data = await api('/api/rules');
      slot.textContent = '';
      slot.appendChild(
        dataTable(
          [
            { label: t('enabled'), render: (r) => el('span', { class: 'sev ' + (r.enabled ? 'low' : 'info'), text: r.enabled ? t('enabled') : t('disabled') }) },
            { label: t('rule'), render: (r) => el('div', {}, [el('div', { text: r.name[ctx.state.lang] || r.name.en }), el('div', { class: 'muted tiny mono', text: r.id })]) },
            { label: t('kind'), render: (r) => t('kind' + r.kind.charAt(0).toUpperCase() + r.kind.slice(1)) },
            { label: t('severity'), render: (r) => severityBadge(r.severity) },
            { label: t('window'), render: (r) => { const w = r.window_seconds || (r.sequence && r.sequence.window_seconds) || 0; return w ? w + 's' : '—'; } },
            { label: t('threshold'), render: (r) => String(r.distinct_threshold || r.threshold || (r.sequence && r.sequence.min_failures) || '—') },
            { label: t('groupBy'), render: (r) => (r.group_by || []).join(', ') || '—' },
            { label: t('mitre'), render: (r) => (r.mitre || []).join(', ') || '—' },
            {
              label: '',
              render: (r) =>
                el('div', { class: 'chips' }, [
                  el('button', {
                    class: 'btn small ghost',
                    type: 'button',
                    text: r.enabled ? '⏸' : '▶',
                    title: t('toggleRule'),
                    onclick: async (evt) => {
                      evt.stopPropagation();
                      await api('/api/rules/' + encodeURIComponent(r.id) + '/toggle', { method: 'POST', body: {} });
                      load();
                    }
                  }),
                  el('button', { class: 'btn small ghost', type: 'button', text: '✎', title: t('editRule'), onclick: (evt) => { evt.stopPropagation(); editRule(r); } }),
                  el('button', {
                    class: 'btn small danger',
                    type: 'button',
                    text: '🗑',
                    title: t('deleteRule'),
                    onclick: async (evt) => {
                      evt.stopPropagation();
                      if (!confirm(t('deleteConfirm'))) return;
                      await api('/api/rules/' + encodeURIComponent(r.id), { method: 'DELETE' });
                      load();
                    }
                  })
                ])
            }
          ],
          data.rules,
          { emptyText: t('none') }
        )
      );
    }

    function editRule(rule) {
      const template = {
        id: 'new_rule',
        name: { en: 'New rule', ar: 'قاعدة جديدة' },
        description: { en: '', ar: '' },
        enabled: true,
        kind: 'threshold',
        severity: 'medium',
        mitre: [],
        match: { action: ['login'], outcome: ['failure'] },
        group_by: ['user'],
        window_seconds: 300,
        threshold: 5,
        cooldown_seconds: 300
      };
      const body = el('div', { class: 'grid' });
      const area = el('textarea', { class: 'json', spellcheck: 'false' });
      area.value = JSON.stringify(rule || template, null, 2);
      const errorBox = el('p', { class: 'error', hidden: 'hidden' });
      body.appendChild(area);
      body.appendChild(errorBox);
      body.appendChild(
        el('button', {
          class: 'btn primary',
          type: 'button',
          text: t('saveRule'),
          onclick: async () => {
            let parsed;
            try {
              parsed = JSON.parse(area.value);
            } catch (err) {
              errorBox.textContent = t('invalidRule') + ': ' + err.message;
              errorBox.hidden = false;
              return;
            }
            try {
              await api('/api/rules', { method: 'POST', body: { rule: parsed } });
              toast(t('ruleSaved'));
              A.closeDrawer();
              load();
            } catch (err) {
              errorBox.textContent = t('invalidRule') + ': ' + ((err.data && err.data.details) || [err.message]).join(' · ');
              errorBox.hidden = false;
            }
          }
        })
      );
      openDrawer(t('editRule') + ' · ' + (rule ? rule.id : t('addRule')), body);
    }

    await load();
  };

  // ------------------------------------------------------------------- ingest

  VIEWS.ingest = async function (container, ctx) {
    const A = H();
    const { api, el, t, toast, fmtNum } = A;
    const uploadCard = el('div', { class: 'card' });
    const inboxCard = el('div', { class: 'card' });
    const apiCard = el('div', { class: 'card' });
    const demoCard = el('div', { class: 'card' });
    container.appendChild(uploadCard);
    container.appendChild(inboxCard);
    container.appendChild(apiCard);
    container.appendChild(demoCard);

    // upload
    uploadCard.appendChild(el('h3', { text: t('uploadTitle') }));
    const drop = el('div', { class: 'drop', text: t('dropFile') });
    const fileInput = el('input', { type: 'file', hidden: 'hidden' });
    const formatSelect = el('select');
    for (const [value, label] of [
      ['auto', t('autoDetect')],
      ['jsonl', 'JSONL / JSON'],
      ['csv', 'CSV'],
      ['syslog', 'syslog'],
      ['cef', 'CEF'],
      ['text', 'key=value / text']
    ]) {
      formatSelect.appendChild(el('option', { value, text: label }));
    }
    const sourceInput = el('input', { type: 'text', placeholder: 'e.g. remote-support', value: 'upload' });
    const resultBox = el('div', { class: 'small' });
    drop.addEventListener('click', () => fileInput.click());
    drop.addEventListener('dragover', (evt) => {
      evt.preventDefault();
      drop.classList.add('hot');
    });
    drop.addEventListener('dragleave', () => drop.classList.remove('hot'));
    drop.addEventListener('drop', (evt) => {
      evt.preventDefault();
      drop.classList.remove('hot');
      if (evt.dataTransfer.files && evt.dataTransfer.files[0]) upload(evt.dataTransfer.files[0]);
    });
    fileInput.addEventListener('change', () => {
      if (fileInput.files[0]) upload(fileInput.files[0]);
    });
    uploadCard.appendChild(drop);
    uploadCard.appendChild(el('div', { class: 'toolbar', style: { marginTop: '12px' } }, [
      el('label', { class: 'field' }, [el('span', { text: t('formats') }), formatSelect]),
      el('label', { class: 'field grow' }, [el('span', { text: t('source') }), sourceInput])
    ]));
    uploadCard.appendChild(fileInput);
    uploadCard.appendChild(resultBox);
    uploadCard.appendChild(el('p', { class: 'hint', text: t('formatHelp') }));

    async function upload(file) {
      const form = new FormData();
      form.append('file', file);
      form.append('format', formatSelect.value);
      form.append('source', sourceInput.value || 'upload');
      drop.textContent = t('uploading');
      try {
        const res = await fetch('/api/upload', { method: 'POST', body: form, credentials: 'same-origin', headers: { 'X-CSRF-Token': ctx.state.csrf } });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'upload_failed');
        resultBox.textContent = t('ingestResult', { e: data.accepted, a: data.alerts, f: data.format });
        if (data.errors && data.errors.length) resultBox.appendChild(el('pre', { class: 'raw', text: data.errors.join('\n') }));
      } catch (err) {
        resultBox.textContent = t('error') + ': ' + err.message;
      } finally {
        drop.textContent = t('dropFile');
      }
    }

    // inbox
    inboxCard.appendChild(el('h3', { text: t('inboxTitle') }));
    const inboxInfo = el('div', { class: 'kv' });
    const inboxResult = el('div', { class: 'small muted' });
    inboxCard.appendChild(inboxInfo);
    inboxCard.appendChild(inboxResult);
    inboxCard.appendChild(
      el('button', {
        class: 'btn small',
        type: 'button',
        text: t('scanNow'),
        style: { marginTop: '10px' },
        onclick: async () => {
          const res = await api('/api/inbox/scan', { method: 'POST', body: {} });
          inboxResult.textContent = t('scanResult', { f: res.result.files, e: res.result.events, a: res.result.alerts });
          loadInbox();
        }
      })
    );

    async function loadInbox() {
      const data = await api('/api/inbox');
      inboxInfo.textContent = '';
      inboxInfo.appendChild(el('dt', { text: t('inboxPath') }));
      inboxInfo.appendChild(el('dd', { class: 'mono', text: data.path }));
      inboxInfo.appendChild(el('dt', { text: t('pendingFiles') }));
      inboxInfo.appendChild(el('dd', { text: String(data.pending.length) + (data.pending.length ? ': ' + data.pending.slice(0, 5).join(', ') : '') }));
      inboxInfo.appendChild(el('dt', { text: t('time') }));
      inboxInfo.appendChild(el('dd', { text: data.last_scan ? A.fmtTime(data.last_scan.at) : '—' }));
    }

    // api
    apiCard.appendChild(el('h3', { text: t('apiTitle') }));
    apiCard.appendChild(el('p', { class: 'muted small', text: t('apiHint') }));
    apiCard.appendChild(
      el('pre', {
        class: 'raw',
        text:
          'curl -X POST "http://127.0.0.1:' +
          (location.port || '8088') +
          '/api/ingest?source=my-app" \\\n  -H "X-API-Key: <TOKEN>" \\\n  -H "Content-Type: application/x-ndjson" \\\n  --data-binary @app-log.jsonl\n\n' +
          '# single JSON object, or syslog lines, both work the same way'
      })
    );

    // demo
    demoCard.appendChild(el('h3', { text: t('demoTitle') }));
    demoCard.appendChild(el('p', { class: 'muted small', text: t('demoHint') }));
    demoCard.appendChild(
      el('button', {
        class: 'btn primary small',
        type: 'button',
        text: t('loadDemo'),
        onclick: async () => {
          const res = await api('/api/demo', { method: 'POST', body: {} });
          toast(t('demoLoaded', { e: res.accepted, a: res.alerts }));
        }
      })
    );

    await loadInbox();
  };

  // -------------------------------------------------------------- investigate

  VIEWS.investigate = async function (container, ctx) {
    const A = H();
    const { api, el, t, fmtTime, fmtNum, severityBadge, statusPill, dataTable, openDrawer } = A;
    const pending = ctx.state.pendingEntity;
    ctx.state.pendingEntity = null;

    const search = el('div', { class: 'card toolbar' });
    const typeSelect = el('select');
    for (const [value, label] of [
      ['user', t('typeUser')],
      ['ip', t('typeIp')],
      ['host', t('typeHost')]
    ]) {
      typeSelect.appendChild(el('option', { value, text: label, selected: pending && pending.type === value }));
    }
    const input = el('input', { type: 'text', placeholder: t('searchEntity'), value: pending ? pending.value : '' });
    search.appendChild(el('label', { class: 'field' }, [el('span', { text: t('entity') }), typeSelect]));
    search.appendChild(el('label', { class: 'field grow' }, [el('span', { text: t('search') }), input]));
    search.appendChild(el('button', { class: 'btn primary', type: 'button', text: t('apply'), onclick: () => run() }));
    container.appendChild(search);
    const out = el('div', { class: 'grid' });
    container.appendChild(out);

    input.addEventListener('keydown', (evt) => {
      if (evt.key === 'Enter') run();
    });

    async function run() {
      const value = input.value.trim();
      if (!value) return;
      out.textContent = '';
      out.appendChild(el('p', { class: 'muted', text: t('loading') }));
      let data;
      try {
        data = await api('/api/entities/' + encodeURIComponent(typeSelect.value) + '/' + encodeURIComponent(value));
      } catch (err) {
        out.textContent = '';
        out.appendChild(el('p', { class: 'error', text: t('noEntity') }));
        return;
      }
      out.textContent = '';
      const s = data.summary;
      if (!s.totals.events && !s.risk.events) {
        out.appendChild(el('div', { class: 'card' }, [el('p', { class: 'muted', text: t('noEntity') })]));
        return;
      }
      const kpis = el('div', { class: 'grid kpi' });
      const cards = [
        [t('entityRisk'), String(s.risk.score), s.risk.score >= 70 ? 'crit' : s.risk.score >= 40 ? 'warn' : ''],
        [t('events'), fmtNum(s.totals.events), ''],
        [t('failure'), fmtNum(s.totals.failures), ''],
        [t('distinctIps'), fmtNum(s.totals.ips), ''],
        [t('distinctUsers'), fmtNum(s.totals.users), '']
      ];
      for (const [label, value2, cls] of cards) {
        kpis.appendChild(el('div', { class: 'card kpi ' + cls }, [el('h3', { text: label }), el('div', { class: 'kpi-value', text: value2 })]));
      }
      out.appendChild(kpis);

      const hourCard = el('div', { class: 'card' });
      hourCard.appendChild(el('h3', { text: t('hourHistogram') }));
      const maxH = Math.max(1, ...s.hours);
      const grid = el('div', { class: 'bars' });
      for (let h = 0; h < 24; h++) {
        if (!s.hours[h]) continue;
        grid.appendChild(
          el('div', { class: 'bar-row' }, [
            el('span', { class: 'mono tiny', text: String(h).padStart(2, '0') + ':00' }),
            el('span', { class: 'bar-track' }, [el('span', { class: 'bar-fill', style: { width: Math.max(3, (s.hours[h] / maxH) * 100) + '%' } })]),
            el('span', { class: 'muted tiny', text: fmtNum(s.hours[h]) })
          ])
        );
      }
      hourCard.appendChild(grid);
      out.appendChild(hourCard);

      const meta = el('div', { class: 'card' });
      meta.appendChild(el('h3', { text: t('details') }));
      const kv = el('dl', { class: 'kv' });
      for (const [k, v] of [
        [t('firstSeen'), fmtTime(s.first_seen)],
        [t('lastSeen'), fmtTime(s.last_seen)],
        [t('action'), s.actions.join(', ') || '—'],
        [t('ip'), s.distinctIps.join(', ') || '—'],
        [t('user'), s.distinctUsers.join(', ') || '—']
      ]) {
        kv.appendChild(el('dt', { text: k }));
        kv.appendChild(el('dd', { class: 'mono', text: String(v) }));
      }
      meta.appendChild(kv);
      out.appendChild(meta);

      if (data.alerts.length) {
        const alertCard = el('div', { class: 'card' });
        alertCard.appendChild(el('h3', { text: t('alerts') }));
        alertCard.appendChild(
          dataTable(
            [
              { label: t('time'), render: (r) => fmtTime(r.last_ts) },
              { label: t('severity'), render: (r) => severityBadge(r.severity) },
              { label: t('rule'), render: (r) => r.rule_name[ctx.state.lang] || r.rule_name.en },
              { label: t('count'), key: 'count' },
              { label: t('status'), render: (r) => statusPill(r.status) }
            ],
            data.alerts,
            { emptyText: t('none') }
          )
        );
        out.appendChild(alertCard);
      }

      const evCard = el('div', { class: 'card' });
      evCard.appendChild(el('h3', { text: t('recentEvents') }));
      evCard.appendChild(
        dataTable(
          [
            { label: t('time'), render: (r) => el('span', { class: 'mono', text: fmtTime(r.ts) }) },
            { label: t('severity'), render: (r) => severityBadge(r.severity) },
            { label: t('action'), key: 'action' },
            { label: t('outcome'), key: 'outcome' },
            { label: t('message'), class: 'trunc', render: (r) => r.message }
          ],
          s.events,
          { emptyText: t('none') }
        )
      );
      out.appendChild(evCard);
    }

    if (pending && pending.value) run();
  };

  // ----------------------------------------------------------------- settings

  VIEWS.settings = async function (container, ctx) {
    const A = H();
    const { api, el, t, toast } = A;
    const data = await api('/api/settings');

    function field(label, input) {
      return el('label', { class: 'field' }, [el('span', { text: label }), input]);
    }
    function toggle(label, checked, onChange) {
      const box = el('input', { type: 'checkbox' });
      box.checked = !!checked;
      box.addEventListener('change', () => onChange(box.checked));
      return el('label', { class: 'switch' }, [box, el('span', { text: label })]);
    }

    const general = el('div', { class: 'card' });
    general.appendChild(el('h3', { text: t('general') }));
    const langSelect = el('select');
    langSelect.appendChild(el('option', { value: 'ar', text: 'العربية', selected: data.language === 'ar' }));
    langSelect.appendChild(el('option', { value: 'en', text: 'English', selected: data.language === 'en' }));
    const soundMin = el('select');
    for (const s of SEVERITIES) soundMin.appendChild(el('option', { value: s, text: t(s), selected: data.sound.minSeverity === s }));
    const retention = el('input', { type: 'number', min: '1', max: '3650', value: data.retentionDays });
    const maxEvents = el('input', { type: 'number', min: '1000', max: '5000000', value: data.maxEvents });
    const maxUpload = el('input', { type: 'number', min: '1', max: '500', value: data.maxUploadMb });
    const learning = el('input', { type: 'number', min: '1', max: '5000', value: data.anomaly.learningEvents });
    const soundBox = el('input', { type: 'checkbox' });
    soundBox.checked = data.sound.enabled !== false;

    general.appendChild(el('div', { class: 'settings-grid' }, [
      field(t('defaultLanguage'), langSelect),
      field(t('soundMinSeverity'), soundMin),
      field(t('retentionDays'), retention),
      field(t('maxEvents'), maxEvents),
      field(t('maxUpload'), maxUpload),
      field(t('anomalyLearning'), learning)
    ]));
    general.appendChild(el('div', { style: { marginTop: '10px' } }, [el('label', { class: 'switch' }, [soundBox, el('span', { text: t('soundAlerts') })])]));

    const email = el('div', { class: 'card' });
    email.appendChild(el('h3', { text: t('emailAlerts') }));
    const emailEnabled = el('input', { type: 'checkbox' });
    emailEnabled.checked = !!data.email.enabled;
    const host = el('input', { type: 'text', value: data.email.host || '', placeholder: 'smtp.gmail.com' });
    const port = el('input', { type: 'number', value: data.email.port || 587 });
    const secure = el('input', { type: 'checkbox' });
    secure.checked = !!data.email.secure;
    const user = el('input', { type: 'text', value: data.email.user || '' });
    const pass = el('input', { type: 'password', value: data.email.pass || '', autocomplete: 'new-password' });
    const from = el('input', { type: 'text', value: data.email.from || '' });
    const to = el('input', { type: 'text', value: data.email.to || '' });
    const minSev = el('select');
    for (const s of SEVERITIES) minSev.appendChild(el('option', { value: s, text: t(s), selected: data.email.minSeverity === s }));
    const emailResult = el('p', { class: 'small muted' });
    email.appendChild(el('div', { style: { marginBottom: '10px' } }, [el('label', { class: 'switch' }, [emailEnabled, el('span', { text: t('emailEnabled') })])]));
    email.appendChild(el('div', { class: 'settings-grid' }, [
      field(t('smtpHost'), host),
      field(t('smtpPort'), port),
      field(t('smtpUser'), user),
      field(t('smtpPass'), pass),
      field(t('smtpFrom'), from),
      field(t('smtpTo'), to),
      field(t('minSeverityNotify'), minSev)
    ]));
    email.appendChild(el('div', { style: { marginTop: '10px' } }, [el('label', { class: 'switch' }, [secure, el('span', { text: t('smtpSecure') })])]));
    email.appendChild(
      el('button', {
        class: 'btn small',
        type: 'button',
        text: t('testEmail'),
        style: { marginTop: '10px' },
        onclick: async () => {
          emailResult.textContent = t('loading');
          try {
            const res = await api('/api/settings/test-email', {
              method: 'POST',
              body: { host: host.value, port: Number(port.value), secure: secure.checked, user: user.value, pass: pass.value, from: from.value, to: to.value }
            });
            emailResult.textContent = res.ok ? t('testSent') : t('testFailed', { e: res.error });
          } catch (err) {
            emailResult.textContent = t('testFailed', { e: err.message });
          }
        }
      })
    );
    email.appendChild(emailResult);

    const webhook = el('div', { class: 'card' });
    webhook.appendChild(el('h3', { text: t('webhookAlerts') }));
    const hookEnabled = el('input', { type: 'checkbox' });
    hookEnabled.checked = !!data.webhook.enabled;
    const hookUrl = el('input', { type: 'text', value: data.webhook.url || '', placeholder: 'https://hooks.slack.com/services/…' });
    const hookMin = el('select');
    for (const s of SEVERITIES) hookMin.appendChild(el('option', { value: s, text: t(s), selected: data.webhook.minSeverity === s }));
    const hookResult = el('p', { class: 'small muted' });
    webhook.appendChild(el('div', { style: { marginBottom: '10px' } }, [el('label', { class: 'switch' }, [hookEnabled, el('span', { text: t('webhookEnabled') })])]));
    webhook.appendChild(el('div', { class: 'settings-grid' }, [field(t('webhookUrl'), hookUrl), field(t('minSeverityNotify'), hookMin)]));
    webhook.appendChild(
      el('button', {
        class: 'btn small',
        type: 'button',
        text: t('testWebhook'),
        style: { marginTop: '10px' },
        onclick: async () => {
          hookResult.textContent = t('loading');
          try {
            const res = await api('/api/settings/test-webhook', { method: 'POST', body: { url: hookUrl.value } });
            hookResult.textContent = res.ok ? t('testSent') : t('testFailed', { e: res.error });
          } catch (err) {
            hookResult.textContent = t('testFailed', { e: err.message });
          }
        }
      })
    );
    webhook.appendChild(hookResult);

    const security = el('div', { class: 'card' });
    security.appendChild(el('h3', { text: t('security') }));
    const secInfo = el('dl', { class: 'kv' });
    secInfo.appendChild(el('dt', { text: t('sessions') }));
    secInfo.appendChild(el('dd', { text: String(data.session.active) }));
    secInfo.appendChild(el('dt', { text: t('dataFolder') }));
    secInfo.appendChild(el('dd', { class: 'mono', text: data.paths.data }));
    security.appendChild(secInfo);
    const tokenBox = el('pre', { class: 'raw', hidden: 'hidden' });
    security.appendChild(
      el('button', {
        class: 'btn small danger',
        type: 'button',
        text: t('rotateToken'),
        style: { marginTop: '10px' },
        onclick: async () => {
          if (!confirm(t('rotateConfirm'))) return;
          const res = await api('/api/settings/rotate-token', { method: 'POST', body: {} });
          tokenBox.textContent = res.token + '\n\n' + t('tokenShownOnce');
          tokenBox.hidden = false;
        }
      })
    );
    security.appendChild(tokenBox);

    const saveBar = el('div', { class: 'card toolbar' });
    saveBar.appendChild(
      el('button', {
        class: 'btn primary',
        type: 'button',
        text: t('save'),
        onclick: async () => {
          await api('/api/settings', {
            method: 'POST',
            body: {
              language: langSelect.value,
              sound: { enabled: soundBox.checked, minSeverity: soundMin.value },
              retentionDays: Number(retention.value),
              maxEvents: Number(maxEvents.value),
              maxUploadMb: Number(maxUpload.value),
              anomaly: { enabled: true, learningEvents: Number(learning.value) },
              email: { enabled: emailEnabled.checked, host: host.value.trim(), port: Number(port.value), secure: secure.checked, user: user.value.trim(), pass: pass.value, from: from.value.trim(), to: to.value.trim(), minSeverity: minSev.value },
              webhook: { enabled: hookEnabled.checked, url: hookUrl.value.trim(), minSeverity: hookMin.value }
            }
          });
          ctx.state.sound = { enabled: soundBox.checked, minSeverity: soundMin.value };
          toast(t('saved'));
          if (langSelect.value !== ctx.state.lang) {
            window.APP.setLang(langSelect.value, true);
          }
        }
      })
    );
    saveBar.appendChild(
      el('button', {
        class: 'btn ghost small',
        type: 'button',
        text: t('resetAnomaly'),
        onclick: async () => {
          await api('/api/settings/reset-anomaly', { method: 'POST', body: {} });
          toast(t('anomalyReset'));
        }
      })
    );

    const about = el('div', { class: 'card' });
    about.appendChild(el('h3', { text: t('about') }));
    about.appendChild(el('p', { class: 'muted small', text: t('aboutText') }));
    about.appendChild(el('p', { class: 'muted tiny mono', text: 'MiniSIEM v' + (ctx.state.version || '') + ' — ' + data.paths.data }));

    container.appendChild(general);
    container.appendChild(email);
    container.appendChild(webhook);
    container.appendChild(security);
    container.appendChild(saveBar);
    container.appendChild(about);
  };

  // -------------------------------------------------------------------- audit

  VIEWS.audit = async function (container, ctx) {
    const A = H();
    const { api, el, t, fmtTime, dataTable } = A;
    const head = el('div', { class: 'card' });
    const slot = el('div');
    const result = el('p', { class: 'small' });
    container.appendChild(head);
    container.appendChild(slot);

    head.appendChild(
      el('div', { class: 'section-title' }, [
        el('div', {}, [el('h3', { text: t('auditLog') }), el('p', { class: 'muted small', text: t('integrity') })]),
        el('button', {
          class: 'btn small',
          type: 'button',
          text: t('verify'),
          onclick: async () => {
            const res = await api('/api/audit/verify');
            result.textContent = res.ok ? t('integrityOk', { n: res.entries }) : t('integrityBroken', { n: res.broken.length });
            result.className = 'small ' + (res.ok ? 'muted' : 'error');
          }
        })
      ])
    );
    head.appendChild(result);

    const data = await api('/api/audit?limit=200');
    slot.appendChild(
      dataTable(
        [
          { label: '#', key: 'n' },
          { label: t('time'), render: (r) => el('span', { class: 'mono', text: fmtTime(r.ts) }) },
          { label: t('actor'), key: 'actor' },
          { label: t('auditAction'), render: (r) => el('span', { class: 'mono', text: r.action }) },
          { label: t('detail'), class: 'trunc', render: (r) => r.detail }
        ],
        data.entries,
        { emptyText: t('none') }
      )
    );
  };
})();
