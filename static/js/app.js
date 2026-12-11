/* =============================================================================
   VulnSight front-end behaviour (vanilla JavaScript + Chart.js 4.4)
   1. Helpers, theme & sidebar   2. Charts (colours read from the CSS theme)
   3. Tables & bulk edit         4. Kanban drag-and-drop
   5. Risk calculator            6. Import drop-zone, CVSS builder, CVE lookup
   7. Global UI
   ========================================================================== */
const VS = (() => {
  // ---- 1. Helpers, theme & sidebar ------------------------------------------
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
  const cssVar = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  const csrf = () => $('input[name="csrf_token"]')?.value || '';
  const data = (id) => JSON.parse(document.getElementById(id).textContent);
  const fmt = (n) => Number(n).toLocaleString('en-GB');

  const charts = [];          // live Chart.js instances (destroyed and rebuilt on theme change)
  let pageInit = null;        // the page's chart builder

  function page(fn) {         // called by each page template
    pageInit = fn;
    document.addEventListener('DOMContentLoaded', renderCharts);
  }
  function renderCharts() {
    if (!window.Chart || !pageInit) return;
    charts.splice(0).forEach(c => c.destroy());
    applyChartDefaults();
    pageInit();
  }

  function setTheme(t) {
    document.documentElement.setAttribute('data-bs-theme', t);
    localStorage.setItem('vs-theme', t);
    renderCharts();
  }
  const toggleTheme = () => setTheme(document.documentElement.getAttribute('data-bs-theme') === 'dark' ? 'light' : 'dark');

  function toggleSidebar() {
    if (window.matchMedia('(max-width: 992px)').matches) { $('#sidebar').classList.toggle('open'); return; }
    const collapsed = document.body.classList.toggle('sb-collapsed');
    localStorage.setItem('vs-sidebar', collapsed ? 'collapsed' : 'open');
    setTimeout(() => charts.forEach(c => c.resize()), 220);
  }

  // ---- 2. Charts ----------------------------------------------------------------
  // Colours come from CSS variables so light and dark each use their own validated steps.
  const C = () => ({
    P1: cssVar('--critical'), P2: cssVar('--serious'), P3: cssVar('--warning'), P4: cssVar('--low'),
    s1: cssVar('--series-1'), s2: cssVar('--series-2'), s3: cssVar('--series-3'), good: cssVar('--good'),
    surface: cssVar('--surface'), text: cssVar('--text'), text2: cssVar('--text-2'), text3: cssVar('--text-3'),
    grid: cssVar('--grid'), border: cssVar('--border'),
  });
  const LABEL = { P1: 'P1 Critical', P2: 'P2 High', P3: 'P3 Medium', P4: 'P4 Low' };

  function applyChartDefaults() {
    const c = C();
    Chart.defaults.color = c.text3;
    Chart.defaults.font.family = 'Inter, system-ui, sans-serif';
    Chart.defaults.font.size = 11;
    Chart.defaults.borderColor = c.grid;
    Chart.defaults.maintainAspectRatio = false;
    Chart.defaults.animation.duration = 400;
    Chart.defaults.plugins.legend.display = false;          // HTML legends are used instead
    Object.assign(Chart.defaults.plugins.tooltip, {
      backgroundColor: c.surface, borderColor: c.border, borderWidth: 1, padding: 10, titleColor: c.text,
      bodyColor: c.text2, cornerRadius: 8, boxPadding: 4, usePointStyle: true,
    });
    // Only override `label`: replacing the whole callbacks object drops Chart.js's other default
    // callbacks (title, footer, ...) and every hover then throws.
    Chart.defaults.plugins.tooltip.callbacks.label = (ctx) => {
      const p = ctx.parsed, v = (p && typeof p === 'object') ? (ctx.chart.options.indexAxis === 'y' ? p.x : p.y) : p;
      return ` ${ctx.dataset.label || ctx.label}: ${fmt(v)}`;
    };
    Chart.defaults.elements.bar.borderRadius = 4;
    Chart.defaults.elements.line.borderWidth = 2;
  }
  const yAxis = () => ({ grid: { color: C().grid }, border: { display: false }, beginAtZero: true, ticks: { precision: 0, callback: (v) => fmt(v) } });
  const xAxis = () => ({ grid: { display: false }, border: { display: false } });
  const barGap = () => ({ borderColor: C().surface, borderWidth: 2, borderSkipped: 'start' });
  const add = (chart) => { charts.push(chart); return chart; };

  function lineChart(el, labels, series) {
    if (!el) return;
    return add(new Chart(el, {
      type: 'line',
      data: { labels, datasets: series.map(s => ({
        label: s.label, data: s.data, borderColor: s.color, backgroundColor: s.color + '1f', fill: !!s.fill, tension: .3,
        pointRadius: 0, pointHoverRadius: 5, pointHoverBorderColor: C().surface, pointHoverBorderWidth: 2,
        pointBackgroundColor: s.color })) },
      options: { interaction: { mode: 'index', intersect: false }, scales: { x: xAxis(), y: yAxis() } },
    }));
  }

  function barChart(el, labels, series, opts = {}) {
    if (!el) return;
    return add(new Chart(el, {
      type: 'bar',
      data: { labels, datasets: series.map(s => ({ label: s.label, data: s.data, backgroundColor: s.color, ...barGap(),
        ...(opts.horizontal ? { borderSkipped: 'left', barThickness: 14 } : { maxBarThickness: 46 }) })) },
      options: { indexAxis: opts.horizontal ? 'y' : 'x', interaction: { mode: 'index', intersect: false },
        scales: opts.horizontal ? { x: yAxis(), y: xAxis() } : { x: xAxis(), y: yAxis() },
        plugins: { tooltip: { callbacks: { label: (ctx) => ` ${ctx.dataset.label}: ${fmt(opts.horizontal ? ctx.parsed.x : ctx.parsed.y)}` } } } },
    }));
  }

  function centerText(value, label) {
    return { id: 'center', afterDraw(chart) {
      const { ctx, chartArea: a } = chart; const x = (a.left + a.right) / 2, y = (a.top + a.bottom) / 2; const c = C();
      ctx.save(); ctx.textAlign = 'center'; ctx.fillStyle = c.text; ctx.font = '700 22px Inter';
      ctx.fillText(value, x, y + 4); ctx.fillStyle = c.text3; ctx.font = '500 11px Inter';
      ctx.fillText(label, x, y + 21); ctx.restore();
    } };
  }

  function priorityDonut(el, prio) {
    if (!el) return;
    const c = C(), keys = Object.keys(prio), total = keys.reduce((s, k) => s + prio[k], 0);
    add(new Chart(el, {
      type: 'doughnut',
      data: { labels: keys.map(k => LABEL[k]), datasets: [{ data: keys.map(k => prio[k]), backgroundColor: keys.map(k => c[k]),
        borderColor: c.surface, borderWidth: 2, hoverOffset: 6 }] },
      options: { cutout: '70%', plugins: { tooltip: { callbacks: { label: (ctx) =>
        ` ${ctx.label}: ${fmt(ctx.parsed)} (${(100 * ctx.parsed / total).toFixed(1)}%)` } } } },
      plugins: [centerText(fmt(total), 'active')],
    }));
  }

  // CVSS severity band vs contextual priority band on the same four levels
  function compareChart(el, sev, prio) {
    const c = C();
    barChart(el, ['Critical / P1', 'High / P2', 'Medium / P3', 'Low / P4'], [
      { label: 'CVSS severity only', data: [sev.Critical, sev.High, sev.Medium, sev.Low + sev.Info], color: c.s1 },
      { label: 'Contextual risk priority', data: ['P1', 'P2', 'P3', 'P4'].map(p => prio[p]), color: c.s2 },
    ]);
  }

  function dashboard(d) {
    lineChart($('#trendChart'), d.trend.labels, [{ label: 'Active findings', data: d.trend.open, color: C().s1, fill: true }]);
    priorityDonut($('#priorityChart'), d.priority);
    compareChart($('#compareChart'), d.severity, d.priority);
  }

  function reports(d) {
    const c = C();
    lineChart($('#riskTrend'), d.trend.labels, [{ label: 'Open risk (sum of scores)', data: d.trend.risk, color: c.s1, fill: true }]);
    barChart($('#flowChart'), d.trend.labels, [
      { label: 'New findings', data: d.trend.new, color: c.s1 },
      { label: 'Verified closed', data: d.trend.closed, color: c.s3 },
    ]);
    compareChart($('#compareChart'), d.severity, d.priority);
    if (d.ba && d.ba.per_function) {
      barChart($('#baChart'), d.ba.per_function.map(r => r.label), [
        { label: 'Before (baseline)', data: d.ba.per_function.map(r => r.before_risk), color: c.s1 },
        { label: 'After (today)', data: d.ba.per_function.map(r => r.after_risk), color: c.s2 },
      ], { horizontal: true });
    }
    if (d.monthly) verificationChart($('#verifyChart'), d.monthly);
  }

  function verificationChart(el, monthly) {
    if (!el) return;
    const c = C();
    add(new Chart(el, {
      type: 'bar',
      data: { labels: monthly.map(m => m.month), datasets: [
        { label: 'Verified fixed', data: monthly.map(m => m.fixed), backgroundColor: c.s3, ...barGap(), stack: 's' },
        { label: 'Still vulnerable', data: monthly.map(m => m.failed), backgroundColor: c.s2, ...barGap(), stack: 's' },
      ] },
      options: { interaction: { mode: 'index', intersect: false }, scales: { x: { ...xAxis(), stacked: true }, y: { ...yAxis(), stacked: true } },
        plugins: { tooltip: { callbacks: { footer: (items) => `Total: ${fmt(items.reduce((t, i) => t + i.parsed.y, 0))}` } } } },
    }));
  }

  function reassessment(d) {
    const c = C();
    verificationChart($('#verifyChart'), d.monthly);
    if (d.ba && d.ba.before) {
      const keys = ['findings', 'high', 'p1', 'kev'], labels = ['Findings', 'P1 + P2', 'P1', 'KEV'];
      barChart($('#baSummary'), labels, [
        { label: 'At baseline', data: keys.map(k => d.ba.before[k]), color: c.s1 },
        { label: 'Still open today', data: keys.map(k => d.ba.after[k]), color: c.s2 },
      ]);
    }
  }

  // ---- 3. Tables & bulk edit -------------------------------------------------
  function initTables() {
    // delegated, so rows that arrive later (a refreshed card) are clickable too
    document.addEventListener('click', (e) => {
      const tr = e.target.closest && e.target.closest('tr[data-href]');
      if (!tr || e.target.closest('a, button, input, select, textarea, label')) return;
      if (e.ctrlKey || e.metaKey) window.open(tr.dataset.href); else location.href = tr.dataset.href;
    });
    const all = $('#selectAll'), bar = $('#bulkBar');
    if (!all || !bar) return;
    const boxes = () => $$('input.row-check');
    const refresh = () => {
      const n = boxes().filter(b => b.checked).length;
      bar.classList.toggle('show', n > 0);
      $('#bulkCount').textContent = n;
    };
    all.addEventListener('change', () => { boxes().forEach(b => (b.checked = all.checked)); refresh(); });
    boxes().forEach(b => b.addEventListener('change', refresh));
    $('#bulkAction')?.addEventListener('change', (e) => $('#bulkAssignee').classList.toggle('d-none', e.target.value !== 'assign'));
  }

  // ---- 4. Kanban drag-and-drop ---------------------------------------------
  function initBoard() {
    const board = $('#board');
    if (!board) return;
    const allowed = JSON.parse(board.dataset.transitions);
    let dragged = null;
    $$('.k-card[draggable="true"]', board).forEach(card => {
      card.addEventListener('dragstart', (e) => {
        dragged = card; card.classList.add('dragging'); e.dataTransfer.effectAllowed = 'move';
        const ok = allowed[card.dataset.status] || [];
        $$('.column-body', board).forEach(col => col.classList.add(ok.includes(col.dataset.status) ? 'drop-ok' : 'drop-no'));
      });
      card.addEventListener('dragend', () => {
        card.classList.remove('dragging');
        $$('.column-body', board).forEach(col => col.classList.remove('drop-ok', 'drop-no'));
      });
    });
    const bump = (status, n) => { const el = $(`[data-count="${status}"]`); if (el) el.textContent = fmt(+el.textContent.replace(/,/g, '') + n); };
    $$('.column-body', board).forEach(col => {
      col.addEventListener('dragover', (e) => { if (col.classList.contains('drop-ok')) e.preventDefault(); });
      col.addEventListener('drop', async (e) => {
        e.preventDefault();
        if (!dragged || !col.classList.contains('drop-ok')) return;
        const card = dragged, from = card.dataset.status, to = col.dataset.status;
        const res = await fetch(board.dataset.moveUrl, {
          method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf() },
          body: JSON.stringify({ id: card.dataset.id, status: to }),
        });
        const out = await res.json().catch(() => ({}));
        if (!res.ok || !out.ok) { toast(out.error || 'Move not allowed', 'danger'); return; }
        col.prepend(card); card.dataset.status = to;
        bump(from, -1); bump(to, 1);
        toast(`${card.dataset.ref} moved to ${to}`, 'success');
      });
    });
  }

  // ---- 5. Risk calculator (calls the real Python engine) -------------------
  function initCalculator() {
    const form = $('#calcForm');
    if (!form) return;
    const names = { severity: 'Technical severity', business: 'Business impact', exposure: 'Exposure',
                    exploit: 'Exploitation', access: 'Access & targeting', controls: 'Verified controls' };
    const budget = JSON.parse(form.dataset.budget);
    const syncKind = () => {
      const cve = form.kind.value === 'cve';
      $$('.only-cve', form).forEach(el => el.classList.toggle('d-none', !cve));
      $$('.only-syn', form).forEach(el => el.classList.toggle('d-none', cve));
    };
    let timer;
    const run = async () => {
      syncKind();
      const p = new URLSearchParams(new FormData(form));
      $('#cvssVal').textContent = (+p.get('cvss')).toFixed(1);
      const r = await (await fetch(`${form.dataset.url}?${p}`)).json();
      const ring = $('#calcRing');
      ring.className = `score-ring ring-${r.priority}`;
      ring.style.setProperty('--v', r.score);
      ring.dataset.tip = `Risk score ${r.score.toFixed(1)} / 100 · ${r.priority} ${LABEL[r.priority]}`;
      $('#calcScore').textContent = r.score.toFixed(1);
      const pr = $('#calcPrio'); pr.className = `badge-x prio-${r.priority}`; pr.textContent = LABEL[r.priority];
      pr.dataset.tip = (JSON.parse(pr.dataset.tips || '{}'))[r.priority] || '';
      $('#calcBreakdown').innerHTML = Object.keys(names).map(k => {
        const v = r.components[k], max = k === 'controls' ? +form.dataset.cap : budget[k];
        const w = Math.min(100, 100 * Math.abs(v) / (max || 1));
        return `<div class="breakdown-row" data-tip="${names[k]}: ${v > 0 ? '+' : ''}${v.toFixed(1)} of ${k === 'controls' ? '-' : ''}${max.toFixed(0)} points"><div class="name">${names[k]}</div>
          <div class="bd-track"><div class="bd-fill ${v < 0 ? 'neg' : ''}" style="width:${w}%"></div></div>
          <div class="bd-val">${v > 0 ? '+' : ''}${v.toFixed(1)} <span class="max">/ ${k === 'controls' ? '-' : ''}${max.toFixed(0)}</span></div></div>`;
      }).join('') + `<div class="d-flex justify-content-between small mt-2"><span class="text-2">Score before guard-rails</span><b>${r.base.toFixed(1)}</b></div>`
        + r.rules.map(x => `<div class="rule-note ${x.includes('capped') ? 'cap' : ''}"><i class="bi bi-sign-turn-right me-1"></i>${x}</div>`).join('')
        + r.gaps.map(x => `<div class="gap-note"><i class="bi bi-question-circle me-1"></i>${x}</div>`).join('');
    };
    form.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(run, 120); });
    $$('[data-preset]').forEach(b => b.addEventListener('click', () => {
      const preset = JSON.parse(b.dataset.preset);
      Object.entries(preset).forEach(([k, v]) => { if (form.elements[k]) form.elements[k].value = v; });
      run();
    }));
    run();
  }

  // ---- 6. Import drop-zone, CVSS builder, CVE lookup ---------------------------
  function initDropzone() {
    const zone = $('#dropzone'), input = $('#fileInput');
    if (!zone || !input) return;
    zone.addEventListener('click', () => input.click());
    ['dragenter', 'dragover'].forEach(ev => zone.addEventListener(ev, (e) => { e.preventDefault(); zone.classList.add('drag'); }));
    ['dragleave', 'drop'].forEach(ev => zone.addEventListener(ev, (e) => { e.preventDefault(); zone.classList.remove('drag'); }));
    zone.addEventListener('drop', (e) => { input.files = e.dataTransfer.files; show(); });
    input.addEventListener('change', show);
    function show() { $('#fileName').textContent = input.files[0] ? `Selected: ${input.files[0].name}` : ''; }
  }

  // CVSS v3.1 base score (same formula as core/cvss.py) for the live builder
  function cvssScore(m) {
    const W = { AV: { N: .85, A: .62, L: .55, P: .2 }, AC: { L: .77, H: .44 }, UI: { N: .85, R: .62 }, CIA: { H: .56, L: .22, N: 0 } };
    const changed = m.S === 'C';
    const PR = changed ? { N: .85, L: .68, H: .5 } : { N: .85, L: .62, H: .27 };
    const iss = 1 - (1 - W.CIA[m.C]) * (1 - W.CIA[m.I]) * (1 - W.CIA[m.A]);
    const impact = changed ? 7.52 * (iss - .029) - 3.25 * Math.pow(iss - .02, 15) : 6.42 * iss;
    const expl = 8.22 * W.AV[m.AV] * W.AC[m.AC] * PR[m.PR] * W.UI[m.UI];
    if (impact <= 0) return 0;
    const roundup = (v) => { const i = Math.round(v * 100000); return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10; };
    return roundup(Math.min(changed ? 1.08 * (impact + expl) : impact + expl, 10));
  }

  function initVulnForm() {
    const form = $('#vulnForm');
    if (!form) return;
    const kind = () => form.querySelector('input[name="kind"]:checked').value;
    const sync = () => {
      $$('.kind-cve', form).forEach(el => el.classList.toggle('d-none', kind() !== 'cve'));
      $$('.kind-syn', form).forEach(el => el.classList.toggle('d-none', kind() !== 'syn'));
    };
    $$('input[name="kind"]', form).forEach(r => r.addEventListener('change', sync));
    sync();
    // CVSS builder -> vector + score
    const builder = $$('select[data-metric]', form);
    const vec = $('#cvssVector');
    const update = () => {
      const m = Object.fromEntries(builder.map(s => [s.dataset.metric, s.value]));
      vec.value = 'CVSS:3.1/' + builder.map(s => `${s.dataset.metric}:${s.value}`).join('/');
      const s = cvssScore(m), sev = s >= 9 ? 'Critical' : s >= 7 ? 'High' : s >= 4 ? 'Medium' : s > 0 ? 'Low' : 'Info';
      $('#cvssOut').innerHTML = `<span class="badge-x sev-${sev.toLowerCase()}">${s.toFixed(1)} ${sev}</span>`;
    };
    builder.forEach(s => s.addEventListener('change', update));
    if (builder.length) update();
    // CVE lookup (NVD live, or the offline snapshot)
    $('#lookupBtn')?.addEventListener('click', async () => {
      const cve = $('#cveId').value.trim(), out = $('#lookupOut');
      out.innerHTML = '<span class="text-3"><span class="spinner-border spinner-border-sm me-2"></span>Querying NVD…</span>';
      const res = await fetch(`${form.dataset.lookup}?cve=${encodeURIComponent(cve)}`);
      const d = await res.json().catch(() => ({}));
      if (d.exists) { out.innerHTML = `Already in the catalogue: <a href="${d.url}">open it</a>.`; return; }
      if (!res.ok) { out.innerHTML = `<span class="overdue">${d.error || 'Lookup failed'}</span>`; return; }
      const r = d.record;
      out.innerHTML = `<div class="card-x p-3 mt-2"><div class="d-flex justify-content-between"><b>${r.cve_id}</b><span class="small text-3">${d.source}</span></div>
        <div class="small mt-1">${(r.description || '').slice(0, 420)}</div>
        <div class="small mt-2 text-2">CVSS <b>${r.cvss_score ?? '—'}</b> · ${r.cvss_vector || ''} · ${r.cwe || ''} · published ${r.published || '—'}
        ${r.kev_date_added ? ' · <span class="badge-x kev">KEV</span>' : ''}</div></div>`;
    });
  }

  // ---- 7. Global UI ------------------------------------------------------------
  function toast(msg, type = 'info') {
    let stack = $('.flash-stack');
    if (!stack) { stack = document.createElement('div'); stack.className = 'flash-stack'; document.body.append(stack); }
    const el = document.createElement('div');
    el.className = `alert alert-${type} alert-dismissible fade show`;
    el.textContent = msg;
    stack.append(el);
    setTimeout(() => el.remove(), 4000);
  }

  // one hover/focus tooltip for every HTML bar, ring and heat-map cell carrying data-tip
  function initTips() {
    const tip = document.createElement('div');
    tip.className = 'vs-tip'; tip.setAttribute('role', 'tooltip'); document.body.appendChild(tip);
    let cur = null;
    const place = (e) => {
      const r = tip.getBoundingClientRect(), pad = 12;
      let x = e.clientX + pad, y = e.clientY + pad;
      if (x + r.width > innerWidth - 8) x = e.clientX - r.width - pad;
      if (y + r.height > innerHeight - 8) y = e.clientY - r.height - pad;
      tip.style.left = `${x}px`; tip.style.top = `${y}px`;
    };
    const show = (el, e) => {
      cur = el; tip.textContent = el.dataset.tip; tip.classList.add('show');
      if (e && e.clientX !== undefined) place(e);
      else { const b = el.getBoundingClientRect(); place({ clientX: b.left, clientY: b.bottom }); }
    };
    const hide = () => { cur = null; tip.classList.remove('show'); };
    const track = (e) => {
      const el = e.target.closest && e.target.closest('[data-tip]');
      if (!el) { if (cur) hide(); return; }
      if (el !== cur || !tip.classList.contains('show')) show(el, e); else place(e);
    };
    document.addEventListener('mouseover', track);
    document.addEventListener('mousemove', track);
    document.addEventListener('focusin', (e) => { const el = e.target.closest('[data-tip]'); if (el) show(el); });
    document.addEventListener('focusout', hide);
    document.addEventListener('scroll', hide, true);
  }

  function initGlobal() {
    document.addEventListener('keydown', (e) => {
      if (e.key === '/' && !e.target.closest('input, textarea, select')) { e.preventDefault(); $('#globalSearch')?.focus(); }
    });
    $('#sidebarToggle')?.addEventListener('click', toggleSidebar);
    $$('#themeToggle, [data-theme-toggle]').forEach(b => b.addEventListener('click', toggleTheme));
    $$('form[data-confirm]').forEach(f => f.addEventListener('submit', (e) => { if (!confirm(f.dataset.confirm)) e.preventDefault(); }));
    $$('[data-print]').forEach(b => b.addEventListener('click', () => window.print()));
    $$('select[data-autosubmit]').forEach(s => s.addEventListener('change', () => { const p = s.form.querySelector('input[name="page"]'); if (p) p.value = 1; s.form.submit(); }));
    // every action button shows that it is working: posted forms get a spinner on the button that
    // sent them (forms handled by fetch() cancel the event first and manage their own button)
    document.addEventListener('submit', (e) => {
      const f = e.target;
      if (e.defaultPrevented || !(f instanceof HTMLFormElement) || f.hasAttribute('data-no-busy')) return;
      if ((f.getAttribute('method') || 'get').toLowerCase() !== 'post' && !f.dataset.busy) return;
      const b = e.submitter || f.querySelector('button[type="submit"], button:not([type])');
      if (!b || b.disabled) return;
      if (b.name) f.append(Object.assign(document.createElement('input'), { type: 'hidden', name: b.name, value: b.value }));
      b.dataset.idle = b.innerHTML;
      b.style.minWidth = `${b.offsetWidth}px`;
      b.disabled = true;
      b.innerHTML = `<span class="spinner-border spinner-border-sm me-1" role="status"></span>${f.dataset.busy || 'Working…'}`;
    });
    // coming back with the browser's Back button: buttons are usable again
    window.addEventListener('pageshow', (e) => {
      if (e.persisted) $$('button[data-idle]').forEach(b => { b.innerHTML = b.dataset.idle; b.disabled = false; delete b.dataset.idle; });
    });
    // filter bars: choices are staged and run only on Apply; the button shows a dot while changes are pending
    $$('form.filter-bar').forEach(f => {
      f.addEventListener('change', (e) => {
        if (e.target.matches('.chip-check input')) e.target.closest('.chip-check').classList.toggle('on', e.target.checked);
        if (e.target.matches('select')) e.target.classList.toggle('is-set', !!e.target.value);
        f.classList.add('dirty');
      });
      f.addEventListener('input', (e) => { if (e.target.matches('input[type=search]')) f.classList.add('dirty'); });
      f.addEventListener('submit', () => {           // empty values add nothing to the URL
        $$('select, input[type=search]', f).forEach(el => { if (!el.value) el.disabled = true; });
        const p = f.querySelector('input[name="page"]'); if (p) p.value = 1;
      });
    });
    // copy / download the text of an element (recovery codes) - no network involved
    const textOf = (sel) => $$(`${sel} > *`).map(e => e.textContent.trim()).join('\n') || $(sel).textContent.trim();
    $$('[data-copy]').forEach(b => b.addEventListener('click', () => {
      navigator.clipboard?.writeText(textOf(b.dataset.copy)).then(() => toast('Copied to the clipboard.', 'success'));
    }));
    $$('[data-download]').forEach(b => b.addEventListener('click', () => {
      const url = URL.createObjectURL(new Blob([textOf(b.dataset.download) + '\n'], { type: 'text/plain' }));
      const a = Object.assign(document.createElement('a'), { href: url, download: b.dataset.filename || 'download.txt' });
      document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
    }));
    // search help: a field from the menu is added to the search box
    document.addEventListener('click', (e) => {
      const item = e.target.closest('.search-help-item');
      if (!item) return;
      const input = item.closest('form, .search-field').querySelector('input[type=search]');
      const cur = input.value.trim();
      input.value = (cur ? cur + ' ' : '') + item.dataset.insert;
      input.focus(); input.setSelectionRange(input.value.length, input.value.length);
      input.form?.classList.add('dirty');
    });
    // tooltips for the collapsed sidebar
    if (window.bootstrap) $$('.side-link').forEach(el => new bootstrap.Tooltip(el, { trigger: 'hover',
      title: () => document.body.classList.contains('sb-collapsed') ? el.getAttribute('title') || el.textContent.trim() : '' }));
    setTimeout(() => $$('.flash-stack .alert-success, .flash-stack .alert-info').forEach(a => a.remove()), 7000);
    // notifications bell: the list is loaded each time it opens
    const bell = $('#bell');
    if (bell) {
      const btn = $('[data-menu]', bell), menu = $('.bell-menu', bell);
      const setCount = (n) => {
        let badge = $('.bell-count', btn);
        if (!n) { badge?.remove(); btn.setAttribute('aria-label', 'Notifications'); return; }
        if (!badge) { badge = document.createElement('span'); badge.className = 'bell-count'; btn.append(badge); }
        badge.textContent = n > 99 ? '99+' : n;
        btn.setAttribute('aria-label', `Notifications: ${n} unread`);
      };
      const load = () => fetch(btn.dataset.menu, { headers: { Accept: 'text/html' } }).then(r => r.text()).then(html => {
        menu.innerHTML = html;
        const m = html.match(/(\d+) unread/); setCount(m ? +m[1] : 0);
      }).catch(() => { menu.innerHTML = '<div class="bell-loading">Notifications could not be loaded.</div>'; });
      bell.addEventListener('show.bs.dropdown', load);
      menu.addEventListener('submit', (e) => {
        const f = e.target.closest('.bell-readall');
        if (!f) return;
        e.preventDefault();
        fetch(f.action, { method: 'POST', body: new FormData(f), headers: { Accept: 'application/json' } })
          .then(r => r.json()).then(j => { setCount(j.unread); toast(`${j.marked} notification${j.marked === 1 ? '' : 's'} marked read.`, 'success'); load(); })
          .catch(() => toast('Could not mark notifications read.', 'danger'));
      });
    }
    initFeeds();
  }

  // ---- 8. Threat intelligence refreshes ------------------------------------------
  // A refresh button posts in the background; the card shows a spinner while the job runs and
  // the cards (and the tables under them) are replaced with the result when it finishes.
  function initFeeds() {
    const page = $('#intelPage');
    if (!page) return;
    let polling = false;
    const swap = () => fetch(location.pathname, { headers: { Accept: 'text/html' } })
      .then(r => r.text()).then(html => {
        const fresh = new DOMParser().parseFromString(html, 'text/html').querySelector('#intelPage');
        if (fresh) page.replaceChildren(...fresh.childNodes);
      });
    const poll = (watch) => {
      polling = true;
      fetch('/intel/status', { headers: { Accept: 'application/json' } }).then(r => r.json()).then(s => {
        if (Object.values(s).some(j => j.running)) { setTimeout(() => poll(watch), 2500); return; }
        polling = false;
        swap().then(() => watch.forEach(name => {
          const j = s[name] || {};
          if (j.state === 'failed') toast(j.message || 'The refresh failed.', 'danger');
          else if (j.state === 'done') toast(j.message, 'success');
        }));
      }).catch(() => setTimeout(() => poll(watch), 6000));
    };
    page.addEventListener('submit', (e) => {
      const form = e.target.closest('form.feed-form');
      if (!form) return;
      e.preventDefault();
      const body = new FormData(form);
      if (e.submitter && e.submitter.name) body.append(e.submitter.name, e.submitter.value);
      const card = form.closest('.feed-card'), name = card.dataset.feed;
      const btn = e.submitter || $('button', form);
      $$('button', form).forEach(b => (b.disabled = true));
      btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Starting…';
      fetch(form.action, { method: 'POST', body, headers: { Accept: 'application/json' } })
        .then(r => r.json().then(j => ({ ok: r.ok, j })))
        .then(({ ok, j }) => {
          toast(j.message, ok ? 'info' : 'warning');
          const run = document.createElement('div');
          run.className = 'small mb-2 job-state'; run.dataset.running = '1'; run.dataset.job = name;
          run.setAttribute('role', 'status');
          run.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Refreshing…';
          const state = $('.job-state, .no-run', card);
          if (state) state.replaceWith(run); else form.before(run);
          btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Running…';
          const watch = [...new Set([name, ...$$('.job-state[data-running]', page).map(el => el.dataset.job)])];
          if (!polling) setTimeout(() => poll(watch), 600);
        })
        .catch(() => { toast('The refresh could not be started.', 'danger'); swap(); });
    });
    const running = $$('.job-state[data-running]', page).map(el => el.dataset.job);
    if (running.length) setTimeout(() => poll(running), 2500);
  }

  document.addEventListener('DOMContentLoaded', () => {
    initGlobal(); initTips(); initTables(); initBoard(); initCalculator(); initDropzone(); initVulnForm();
  });

  return { page, data, dashboard, reports, reassessment, toast };
})();
