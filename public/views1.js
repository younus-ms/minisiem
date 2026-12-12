/* MiniSIEM views: dashboard, events, alerts. */
(function () {
  'use strict';
  const VIEWS = (window.VIEWS = window.VIEWS || {});

  function H() {
    return window.APP;
  }

  // ---------------------------------------------------------------- dashboard

  VIEWS.dashboard = async function (container, ctx) {
    const A = H();
    const { api, el, t, fmtTime, fmtNum, severityBadge, statusPill, barChart, donut, barList, heatmap, dataTable, openDrawer } = A;
    let hours = ctx.state.dashHours || 24;

    const kpis = el('div', { class: 'grid kpi' });
    const chartCard = el('div', { class: 'card' });
    const sideCard = el('div', { class: 'card' });
    const lower = el('div', { class: 'grid two' });
    const riskCard = el('div', { class: 'card' });
    const alertsCard = el('div', { class: 'card' });
    const metaCard = el('div', { class: 'card' });

    container.appendChild(kpis);
    container.appendChild(el('div', { class: 'grid two' }, [chartCard, sideCard]));
    container.appendChild(lower);
    container.appendChild(el('div', { class: 'grid two' }, [riskCard, alertsCard]));
    container.appendChild(metaCard);

    async function load() {
      const [stats, alertList] = await Promise.all([api('/api/stats?hours=' + hours), api('/api/alerts?status=open,investigating&limit=8')]);
      ctx.setCounts({ alerts: stats.alerts });
      const s = stats.stats;

      kpis.textContent = '';
      const topRisk = s.riskiest && s.riskiest.length ? s.riskiest[0] : null;
      const cards = [
        { label: t('kpiEvents'), value: fmtNum(s.total), sub: t(hours === 24 ? 'range24h' : hours === 168 ? 'range7d' : 'range30d') },
        { label: t('kpiFailures'), value: fmtNum(s.failures), sub: Math.round((s.failures / Math.max(1, s.total)) * 100) + '%' },
        { label: t('kpiOpenAlerts'), value: fmtNum(stats.alerts.openTotal), sub: t('kpiCritical') + ': ' + fmtNum(stats.alerts.openBySeverity.critical), cls: stats.alerts.openTotal ? 'warn' : 'ok' },
        { label: t('kpiRisk'), value: topRisk ? String(topRisk.score) : '0', sub: topRisk ? topRisk.type + ' ' + topRisk.value : t('none'), cls: 'crit' },
        { label: t('kpiSources'), value: fmtNum(stats.sources.length), sub: t('rulesActive') + ': ' + stats.rules_active + '/' + stats.rules_total }
      ];
      for (const c of cards) {
        kpis.appendChild(
          el('div', { class: 'card kpi ' + (c.cls || '') }, [
            el('h3', { text: c.label }),
            el('div', { class: 'kpi-value', text: c.value }),
            el('div', { class: 'kpi-sub', text: c.sub || '' })
          ])
        );
      }

      // time chart
      chartCard.textContent = '';
      chartCard.appendChild(
        el('div', { class: 'section-title' }, [
          el('h3', { text: t('eventsChart') }),
          el(
            'div',
            { class: 'chips' },
            [
              [24, 'range24h'],
              [168, 'range7d'],
              [720, 'range30d']
            ].map(([h, key]) =>
              el('button', {
                class: 'btn small' + (hours === h ? ' primary' : ' ghost'),
                type: 'button',
                text: t(key),
                onclick: () => {
                  hours = h;
                  ctx.state.dashHours = h;
                  load().catch(() => {});
                }
              })
            )
          )
        ])
      );
      chartCard.appendChild(barChart(s.series, { width: 720, height: 180 }));
      chartCard.appendChild(
        el('div', { class: 'legend' }, [
          el('span', {}, [el('span', { class: 'swatch', style: { background: 'rgba(59,130,246,.75)' } }), t('kpiEvents')]),
          el('span', {}, [el('span', { class: 'swatch', style: { background: 'rgba(244,63,94,.85)' } }), t('kpiFailures')])
        ])
      );

      // severity donut
      sideCard.textContent = '';
      sideCard.appendChild(el('h3', { text: t('severityMix') }));
      const colors = { info: '#64748b', low: '#38bdf8', medium: '#fbbf24', high: '#fb923c', critical: '#f43f5e' };
      const parts = ['critical', 'high', 'medium', 'low', 'info'].map((sev) => ({ label: t(sev), value: s.bySeverity[sev] || 0, color: colors[sev] }));
      const sevMax = Math.max(1, ...parts.map((p) => p.value));
      sideCard.appendChild(el('div', { style: { display: 'flex', gap: '16px', alignItems: 'center', flexWrap: 'wrap' } }, [
        donut(parts, 150),
        el(
          'div',
          { class: 'bars', style: { flex: '1 1 140px' } },
          parts.map((p) =>
            el('div', { class: 'bar-row' }, [
              el('span', { text: p.label }),
              el('span', { class: 'bar-track' }, [el('span', { class: 'bar-fill', style: { width: Math.max(2, (p.value / sevMax) * 100) + '%', background: p.color } })]),
              el('span', { class: 'muted tiny', text: fmtNum(p.value) })
            ])
          )
        )
      ]));

      // lower: top ips/users/sources/actions
      lower.textContent = '';
      const blocks = [
        [t('topIps'), s.topIps],
        [t('topUsers'), s.topUsers],
        [t('topSources'), s.topSources],
        [t('topActions'), s.topActions]
      ];
      for (const [title, items] of blocks) {
        const card = el('div', { class: 'card' });
        card.appendChild(el('h3', { text: title }));
        card.appendChild(barList(items, 6));
        lower.appendChild(card);
      }

      // heatmap + mitre
      const heatCard = el('div', { class: 'card' });
      heatCard.appendChild(el('h3', { text: t('heatmap') }));
      heatCard.appendChild(heatmap(s.heatmap));
      lower.appendChild(heatCard);

      const mitreCard = el('div', { class: 'card' });
      mitreCard.appendChild(el('h3', { text: t('mitreCoverage') }));
      mitreCard.appendChild(barList(s.mitre.map((m) => ({ value: m.value, count: m.count })), 8));
      lower.appendChild(mitreCard);

      // riskiest entities
      riskCard.textContent = '';
      riskCard.appendChild(el('h3', { text: t('riskiest') }));
      riskCard.appendChild(
        dataTable(
          [
            { label: t('entity'), render: (r) => el('span', { class: 'mono', text: r.type + ': ' + r.value }) },
            { label: t('entityRisk'), render: (r) => el('span', { class: 'sev ' + (r.score >= 70 ? 'critical' : r.score >= 40 ? 'high' : r.score >= 20 ? 'medium' : 'low'), text: String(r.score) }) },
            { label: t('events'), key: 'events' },
            { label: t('alerts'), key: 'alerts' }
          ],
          s.riskiest || [],
          {
            emptyText: t('none'),
            onRow: (r) => {
              location.hash = 'investigate';
              window.APP.state.pendingEntity = { type: r.type, value: r.value };
              window.APP.route('investigate');
            }
          }
        )
      );

      // recent alerts
      alertsCard.textContent = '';
      alertsCard.appendChild(
        el('div', { class: 'section-title' }, [
          el('h3', { text: t('recentAlerts') }),
          el('button', { class: 'btn small ghost', type: 'button', text: t('viewAll'), onclick: () => window.APP.route('alerts') })
        ])
      );
      alertsCard.appendChild(
        dataTable(
          [
            { label: t('time'), render: (r) => fmtTime(r.last_ts, false) },
            { label: t('severity'), render: (r) => severityBadge(r.severity) },
            { label: t('rule'), render: (r) => r.rule_name[ctx.state.lang] || r.rule_name.en },
            { label: t('entity'), render: (r) => el('span', { class: 'mono', text: [r.entity.user, r.entity.ip].filter(Boolean).join(' / ') || '—' }) },
            { label: t('count'), key: 'count' },
            { label: t('status'), render: (r) => statusPill(r.status) }
          ],
          alertList.items,
          {
            emptyText: t('noAlertsYet'),
            onRow: (r) => {
              ctx.state.openAlertId = r.id;
              window.APP.route('alerts');
            }
          }
        )
      );

      // footer meta + demo
      metaCard.textContent = '';
      metaCard.appendChild(
        el('div', { class: 'section-title' }, [
          el('div', { class: 'muted small' }, [
            el('div', { text: t('anomaliesTracked') + ': ' + fmtNum(stats.anomalies.tracked) + ' — ' + t('events') + ' ' + fmtNum(stats.totals.events_in_memory) + '/' + fmtNum(stats.totals.max_events) }),
            el('div', {
              text:
                t('notificationStatus') +
                ': ' +
                (stats.notification.email.configured ? t('emailConfigured') : t('emailNotConfigured')) +
                ' · Webhook: ' +
                (stats.notification.webhook.configured ? 'on' : 'off') +
                ' · ' +
                t('lastSend') +
                ': ' +
                ((stats.notification.email.last && fmtTime(stats.notification.email.last.at)) || '—')
            })
          ]),
          el('button', {
            class: 'btn small',
            type: 'button',
            text: t('loadDemo'),
            onclick: async (evt) => {
              evt.target.disabled = true;
              try {
                const res = await api('/api/demo', { method: 'POST', body: {} });
                A.toast(t('demoLoaded', { e: res.accepted, a: res.alerts }));
                await load();
              } catch (err) {
                A.toast(t('error') + ': ' + err.message, true);
              } finally {
                evt.target.disabled = false;
              }
            }
          })
        ])
      );
      metaCard.appendChild(el('p', { class: 'muted tiny', text: t('demoHint') }));
    }

    await load();
  };

  // ------------------------------------------------------------------- events

  const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
  const OUTCOMES = ['success', 'failure', 'unknown'];

  VIEWS.events = async function (container, ctx) {
    const A = H();
    const { api, el, t, fmtTime, fmtNum, severityBadge, dataTable, openDrawer } = A;
    const filters = Object.assign({ q: '', severity: '', outcome: '', source: '', sort: 'desc', offset: 0, limit: 100, from: '', to: '' }, ctx.state.eventFilters || {});
    ctx.state.eventFilters = filters;

    const toolbar = el('div', { class: 'card toolbar' });
    const resultLine = el('div', { class: 'muted small' });
    const tableSlot = el('div');
    const pager = el('div', { class: 'toolbar' });
    container.appendChild(toolbar);
    container.appendChild(resultLine);
    container.appendChild(tableSlot);
    container.appendChild(pager);

    const qInput = el('input', { type: 'text', placeholder: t('searchPlaceholder'), value: filters.q });
    const sevSelect = el('select');
    sevSelect.appendChild(el('option', { value: '', text: t('all') + ' — ' + t('severity') }));
    for (const s of SEVERITIES) sevSelect.appendChild(el('option', { value: s, text: t(s), selected: filters.severity === s }));
    const outSelect = el('select');
    outSelect.appendChild(el('option', { value: '', text: t('all') + ' — ' + t('outcome') }));
    for (const o of OUTCOMES) outSelect.appendChild(el('option', { value: o, text: t(o), selected: filters.outcome === o }));
    const sourceInput = el('input', { type: 'text', placeholder: t('source'), value: filters.source });
    const fromInput = el('input', { type: 'datetime-local', value: filters.from });
    const toInput = el('input', { type: 'datetime-local', value: filters.to });
    const sortSelect = el('select');
    sortSelect.appendChild(el('option', { value: 'desc', text: t('sortNewest') }));
    sortSelect.appendChild(el('option', { value: 'asc', text: t('sortOldest'), selected: filters.sort === 'asc' }));

    toolbar.appendChild(el('label', { class: 'field grow' }, [el('span', { text: t('search') }), qInput]));
    toolbar.appendChild(el('label', { class: 'field' }, [el('span', { text: t('severity') }), sevSelect]));
    toolbar.appendChild(el('label', { class: 'field' }, [el('span', { text: t('outcome') }), outSelect]));
    toolbar.appendChild(el('label', { class: 'field' }, [el('span', { text: t('source') }), sourceInput]));
    toolbar.appendChild(el('label', { class: 'field' }, [el('span', { text: t('from') }), fromInput]));
    toolbar.appendChild(el('label', { class: 'field' }, [el('span', { text: t('to') }), toInput]));
    toolbar.appendChild(el('label', { class: 'field' }, [el('span', { text: t('time') }), sortSelect]));
    toolbar.appendChild(
      el('button', {
        class: 'btn primary',
        type: 'button',
        text: t('apply'),
        onclick: () => {
          readFilters();
          filters.offset = 0;
          load();
        }
      })
    );
    toolbar.appendChild(
      el('button', {
        class: 'btn ghost',
        type: 'button',
        text: t('reset'),
        onclick: () => {
          Object.assign(filters, { q: '', severity: '', outcome: '', source: '', from: '', to: '', offset: 0 });
          qInput.value = '';
          sevSelect.value = '';
          outSelect.value = '';
          sourceInput.value = '';
          fromInput.value = '';
          toInput.value = '';
          load();
        }
      })
    );

    function readFilters() {
      filters.q = qInput.value.trim();
      filters.severity = sevSelect.value;
      filters.outcome = outSelect.value;
      filters.source = sourceInput.value.trim();
      filters.sort = sortSelect.value;
      filters.from = fromInput.value ? new Date(fromInput.value).toISOString() : '';
      filters.to = toInput.value ? new Date(toInput.value).toISOString() : '';
    }

    function queryString(extra) {
      const params = new URLSearchParams();
      if (filters.q) params.set('q', filters.q);
      if (filters.severity) params.set('severity', filters.severity);
      if (filters.outcome) params.set('outcome', filters.outcome);
      if (filters.source) params.set('source', filters.source);
      if (filters.from) params.set('from', filters.from);
      if (filters.to) params.set('to', filters.to);
      if (extra) for (const k of Object.keys(extra)) params.set(k, extra[k]);
      return params.toString();
    }

    async function load() {
      const data = await api('/api/events?' + queryString({ limit: filters.limit, offset: filters.offset, sort: filters.sort }));
      resultLine.textContent = t('total') + ': ' + fmtNum(data.total);
      tableSlot.textContent = '';
      tableSlot.appendChild(
        dataTable(
          [
            { label: t('time'), render: (r) => el('span', { class: 'mono', text: fmtTime(r.ts) }) },
            { label: t('severity'), render: (r) => severityBadge(r.severity) },
            { label: t('source'), render: (r) => el('span', { class: 'tiny', text: r.source + ' / ' + r.format }) },
            { label: t('user'), render: (r) => el('span', { class: 'mono', text: r.user || '—' }) },
            { label: t('ip'), render: (r) => el('span', { class: 'mono', text: r.src_ip || '—' }) },
            { label: t('action'), key: 'action' },
            { label: t('outcome'), render: (r) => (r.outcome === 'failure' ? el('span', { class: 'sev high', text: t('failure') }) : r.outcome === 'success' ? el('span', { class: 'sev low', text: t('success') }) : el('span', { class: 'muted', text: t('unknown') })) },
            { label: t('message'), class: 'trunc', render: (r) => el('span', { text: r.message, title: r.message }) }
          ],
          data.items,
          { emptyText: t('noEvents'), onRow: (r) => showEvent(r.id) }
        )
      );

      pager.textContent = '';
      pager.appendChild(el('button', {
        class: 'btn small ghost',
        type: 'button',
        text: '‹',
        disabled: filters.offset === 0,
        onclick: () => {
          filters.offset = Math.max(0, filters.offset - filters.limit);
          load();
        }
      }));
      pager.appendChild(el('span', { class: 'muted small', text: t('page') + ' ' + (Math.floor(filters.offset / filters.limit) + 1) + ' ' + t('of') + ' ' + Math.max(1, Math.ceil(data.total / filters.limit)) }));
      pager.appendChild(el('button', {
        class: 'btn small ghost',
        type: 'button',
        text: '›',
        disabled: filters.offset + filters.limit >= data.total,
        onclick: () => {
          filters.offset += filters.limit;
          load();
        }
      }));
      const link = (fmt) => el('a', { class: 'btn small ghost', href: '/api/export/events?fmt=' + fmt + '&' + queryString(), text: fmt === 'csv' ? t('exportCsv') : t('exportJsonl') });
      pager.appendChild(link('csv'));
      pager.appendChild(link('jsonl'));
    }

    async function showEvent(id) {
      const data = await api('/api/events/' + encodeURIComponent(id));
      const evt = data.event;
      const body = el('div', { class: 'grid' });
      const kv = el('dl', { class: 'kv' });
      const rows = [
        [t('time'), fmtTime(evt.ts)],
        [t('severity'), t(evt.severity)],
        [t('source'), evt.source + ' (' + evt.format + ')'],
        [t('host'), evt.host || '—'],
        [t('user'), evt.user || '—'],
        [t('ip'), evt.src_ip || '—'],
        [t('action'), evt.action],
        [t('outcome'), t(evt.outcome)],
        [t('mitre'), (evt.mitre || []).join(', ') || '—'],
        [t('message'), evt.message]
      ];
      for (const [k, v] of rows) {
        kv.appendChild(el('dt', { text: k }));
        kv.appendChild(el('dd', { text: String(v) }));
      }
      body.appendChild(kv);
      if (evt.user) body.appendChild(el('button', { class: 'btn small', type: 'button', text: t('investigate') + ': ' + evt.user, onclick: () => goEntity('user', evt.user) }));
      if (evt.src_ip) body.appendChild(el('button', { class: 'btn small', type: 'button', text: t('investigate') + ': ' + evt.src_ip, onclick: () => goEntity('ip', evt.src_ip) }));
      body.appendChild(el('h4', { text: t('rawLine') }));
      body.appendChild(el('pre', { class: 'raw', text: evt.raw }));
      body.appendChild(el('h4', { text: t('parsedFields') }));
      body.appendChild(el('pre', { class: 'raw', text: JSON.stringify(evt.fields, null, 2) }));
      if (data.related_alerts.length) {
        body.appendChild(el('h4', { text: t('relatedAlerts') }));
        for (const alert of data.related_alerts) {
          body.appendChild(
            el('div', { class: 'note-item' }, [
              severityBadge(alert.severity),
              el('span', { text: ' ' + (alert.rule_name[ctx.state.lang] || alert.rule_name.en) + ' — ' }),
              statusPill(alert.status)
            ])
          );
        }
      }
      openDrawer(t('eventDetail') + ' · ' + evt.id, body);
    }

    function goEntity(type, value) {
      ctx.state.pendingEntity = { type, value };
      A.closeDrawer();
      window.APP.route('investigate');
    }

    await load();
  };

  // ------------------------------------------------------------------- alerts

  VIEWS.alerts = async function (container, ctx, openId) {
    const A = H();
    const { api, el, t, fmtTime, fmtNum, severityBadge, statusPill, dataTable, openDrawer } = A;
    const filters = Object.assign({ status: 'open,investigating', severity: '', q: '' }, ctx.state.alertFilters || {});
    ctx.state.alertFilters = filters;
    if (!openId && ctx.state.openAlertId) {
      openId = ctx.state.openAlertId;
      ctx.state.openAlertId = null;
    }

    const toolbar = el('div', { class: 'card toolbar' });
    const tableSlot = el('div');
    container.appendChild(toolbar);
    container.appendChild(tableSlot);

    const statusSelect = el('select');
    for (const [value, label] of [
      ['open,investigating', t('open') + ' + ' + t('investigating')],
      ['', t('all')],
      ['open', t('open')],
      ['investigating', t('investigating')],
      ['closed', t('closed')],
      ['false_positive', t('false_positive')]
    ]) {
      statusSelect.appendChild(el('option', { value, text: label, selected: filters.status === value }));
    }
    const sevSelect = el('select');
    sevSelect.appendChild(el('option', { value: '', text: t('all') + ' — ' + t('severity') }));
    for (const s of SEVERITIES) sevSelect.appendChild(el('option', { value: s, text: t(s), selected: filters.severity === s }));
    const qInput = el('input', { type: 'text', placeholder: t('search'), value: filters.q });

    toolbar.appendChild(el('label', { class: 'field' }, [el('span', { text: t('status') }), statusSelect]));
    toolbar.appendChild(el('label', { class: 'field' }, [el('span', { text: t('severity') }), sevSelect]));
    toolbar.appendChild(el('label', { class: 'field grow' }, [el('span', { text: t('search') }), qInput]));
    toolbar.appendChild(el('button', {
      class: 'btn primary',
      type: 'button',
      text: t('apply'),
      onclick: () => {
        filters.status = statusSelect.value;
        filters.severity = sevSelect.value;
        filters.q = qInput.value.trim();
        load();
      }
    }));
    toolbar.appendChild(el('a', { class: 'btn small ghost', href: '/api/export/alerts?fmt=csv&status=' + encodeURIComponent(filters.status), text: t('exportCsv') }));
    toolbar.appendChild(el('a', { class: 'btn small ghost', href: '/api/export/alerts?fmt=jsonl&status=' + encodeURIComponent(filters.status), text: t('exportJsonl') }));

    async function load() {
      const params = new URLSearchParams();
      if (filters.status) params.set('status', filters.status);
      if (filters.severity) params.set('severity', filters.severity);
      if (filters.q) params.set('q', filters.q);
      params.set('limit', '200');
      const data = await api('/api/alerts?' + params.toString());
      ctx.setCounts({ alerts: data.counts });
      tableSlot.textContent = '';
      tableSlot.appendChild(
        dataTable(
          [
            { label: t('time'), render: (r) => el('span', { class: 'mono', text: fmtTime(r.last_ts) }) },
            { label: t('severity'), render: (r) => severityBadge(r.severity) },
            { label: t('rule'), render: (r) => el('span', { text: r.rule_name[ctx.state.lang] || r.rule_name.en }) },
            { label: t('entity'), render: (r) => el('span', { class: 'mono', text: [r.entity.user, r.entity.ip, r.entity.host].filter(Boolean).join(' / ') || '—' }) },
            { label: t('count'), key: 'count' },
            { label: t('mitre'), render: (r) => (r.mitre || []).join(', ') },
            { label: t('status'), render: (r) => statusPill(r.status) },
            { label: t('notes'), key: 'notes' }
          ],
          data.items,
          { emptyText: t('noAlerts'), onRow: (r) => showAlert(r.id) }
        )
      );
      if (openId) {
        const id = openId;
        openId = null;
        showAlert(id);
      }
    }

    async function showAlert(id) {
      const data = await api('/api/alerts/' + encodeURIComponent(id));
      const alert = data.alert;
      const body = el('div', { class: 'grid' });
      const kv = el('dl', { class: 'kv' });
      const pairs = [
        [t('rule'), alert.rule_name[ctx.state.lang] || alert.rule_name.en],
        [t('severity'), t(alert.severity)],
        [t('status'), t(alert.status)],
        [t('count'), String(alert.count)],
        [t('firstSeen'), fmtTime(alert.ts)],
        [t('lastSeen'), fmtTime(alert.last_ts)],
        [t('entity'), [alert.entity.user, alert.entity.ip, alert.entity.host].filter(Boolean).join(' / ') || '—'],
        [t('mitre'), (alert.mitre || []).join(', ') || '—'],
        [t('whyFired'), alert.rule_description[ctx.state.lang] || alert.rule_description.en || '—'],
        [t('details'), JSON.stringify(alert.details || {})]
      ];
      for (const [k, v] of pairs) {
        kv.appendChild(el('dt', { text: k }));
        kv.appendChild(el('dd', { text: String(v) }));
      }
      body.appendChild(kv);

      // status buttons
      const statusRow = el('div', { class: 'chips' });
      for (const [status, label] of [
        ['investigating', t('markInvestigating')],
        ['closed', t('markClosed')],
        ['false_positive', t('markFalsePositive')],
        ['open', t('reopen')]
      ]) {
        if (status === alert.status) continue;
        statusRow.appendChild(
          el('button', {
            class: 'btn small',
            type: 'button',
            text: label,
            onclick: async () => {
              await api('/api/alerts/' + encodeURIComponent(id), { method: 'POST', body: { status } });
              A.toast(t('statusChanged'));
              await load();
              showAlert(id);
            }
          })
        );
      }
      body.appendChild(el('h4', { text: t('status') }));
      body.appendChild(statusRow);

      body.appendChild(el('h4', { text: t('evidenceEvents') }));
      if (!data.evidence.length) body.appendChild(el('p', { class: 'muted small', text: t('none') }));
      else {
        body.appendChild(
          dataTable(
            [
              { label: t('time'), render: (r) => el('span', { class: 'mono', text: fmtTime(r.ts) }) },
              { label: t('severity'), render: (r) => severityBadge(r.severity) },
              { label: t('user'), render: (r) => r.user || '—' },
              { label: t('ip'), render: (r) => r.src_ip || '—' },
              { label: t('message'), class: 'trunc', render: (r) => r.message }
            ],
            data.evidence,
            { emptyText: t('none') }
          )
        );
      }

      body.appendChild(el('h4', { text: t('analystNotes') }));
      for (const note of alert.notes || []) {
        body.appendChild(el('div', { class: 'note-item' }, [el('div', { class: 'muted tiny', text: fmtTime(note.ts) + ' · ' + note.actor }), el('div', { text: note.text })]));
      }
      const noteInput = el('textarea', { rows: '3', placeholder: t('notePlaceholder') });
      body.appendChild(noteInput);
      body.appendChild(
        el('button', {
          class: 'btn primary small',
          type: 'button',
          text: t('addNote'),
          onclick: async () => {
            const note = noteInput.value.trim();
            if (!note) return;
            await api('/api/alerts/' + encodeURIComponent(id), { method: 'POST', body: { note } });
            A.toast(t('saved'));
            showAlert(id);
            await load();
          }
        })
      );

      if (data.rule) {
        body.appendChild(el('h4', { text: t('ruleDefinition') }));
        body.appendChild(el('pre', { class: 'raw', text: JSON.stringify(data.rule, null, 2) }));
      }

      openDrawer(t('alertDetail') + ' · ' + alert.id, body);
    }

    await load();
  };
})();
