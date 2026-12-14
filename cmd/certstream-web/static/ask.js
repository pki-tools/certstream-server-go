// Ask page: a question in, a dashboard of panels out.
'use strict';

const EXAMPLES = [
  'Which 10 CAs issued the most certificates yesterday?',
  "How many certificates did Let's Encrypt issue each day this week?",
  'Show valid certificates for www.github.com',
  'Which CAs issue certificates for organisations with "bank" in their name?',
];

const MODEL_KEY = 'cw.ask.model';

// --- Panels -----------------------------------------------------------------

function colIndex(meta, name) {
  return meta.findIndex((m) => m.name === name);
}

// miniTable shows a result as a sortable table, 200 rows at first.
function miniTable(meta, rows) {
  const table = h('table', { class: 'data' });
  const tbody = h('tbody');
  let shown = 200, sortCol = -1, desc = false, data = rows;

  const draw = () => {
    tbody.replaceChildren(...data.slice(0, shown).map((r) => h('tr', certKeyFromRow(meta, r) ? {
      class: 'row', title: 'Open this certificate',
      onclick: () => { if (!window.getSelection().toString()) openCert(certKeyFromRow(meta, r)); },
    } : {}, meta.map((m, i) => {
      const td = h('td', { class: isNumType(m.type) ? 'num' : isDateType(m.type) ? 'mono' : '' });
      const s = r[i] == null ? 'NULL' : cellText(r[i]);
      td.textContent = s;
      if (s.length > 40) td.title = s.slice(0, 2000);
      return td;
    }))));
    more.hidden = data.length <= shown;
    more.textContent = `Show all ${fmtN(data.length)} rows`;
  };

  const head = h('tr', {}, meta.map((m, i) => h('th', {
    class: isNumType(m.type) ? 'num' : '',
    title: `${m.name} (${m.type}). Click to sort.`,
    onclick: () => {
      desc = sortCol === i ? !desc : isNumType(m.type) || isDateType(m.type);
      sortCol = i;
      const num = isNumType(m.type);
      const key = (r) => (r[i] == null ? null : num ? Number(r[i]) : cellText(r[i]));
      data = [...rows].sort((a, b) => {
        const x = key(a), y = key(b);
        if (x === y) return 0;
        if (x === null) return 1;
        if (y === null) return -1;
        return (x < y ? -1 : 1) * (desc ? -1 : 1);
      });
      for (const th of head.children) th.removeAttribute('aria-sort');
      head.children[i].setAttribute('aria-sort', desc ? 'descending' : 'ascending');
      draw();
    },
  }, m.name)));

  const more = h('button', { type: 'button', class: 'tool', onclick: () => { shown = data.length; draw(); } });
  table.append(h('thead', {}, head), tbody);
  draw();
  return h('div', {}, h('div', { class: 'table-wrap panel-table' }, table), h('div', { class: 'more' }, more));
}

function statTile(meta, rows) {
  const i = meta.findIndex((m) => isNumType(m.type));
  const v = rows.length && i >= 0 ? rows[0][i] : null;
  const label = meta[i] ? meta[i].name : '';
  return h('div', { class: 'stat' },
    h('div', { class: 'stat-value' }, v == null ? '–' : fmtN(v)),
    h('div', { class: 'stat-label' }, label));
}

// chartFor draws a panel's chart, or returns null to show a table.
function chartFor(p, width) {
  const { meta, data: rows } = p.table;
  if (!rows.length) return h('p', { class: 'hint' }, 'The query returned no rows.');
  switch (p.viz) {
    case 'stat':
      return statTile(meta, rows);
    case 'bar': {
      const xi = colIndex(meta, p.x), yi = colIndex(meta, p.y[0]);
      const items = rows.slice(0, 50).map((r) => ({ value: cellText(r[xi]), count: Number(r[yi]) || 0 }));
      return barList(items, null);
    }
    case 'column':
    case 'line': {
      const xi = colIndex(meta, p.x);
      let xs, series;
      if (p.series) {
        ({ xs, series } = longToSeries(rows, xi, colIndex(meta, p.series), colIndex(meta, p.y[0])));
      } else {
        const sorted = [...rows].sort((a, b) => (cellText(a[xi]) < cellText(b[xi]) ? -1 : 1));
        xs = sorted.map((r) => cellText(r[xi]));
        series = p.y.slice(0, 8).map((y) => {
          const yi = colIndex(meta, y);
          return { name: y, values: sorted.map((r) => (r[yi] == null ? null : Number(r[yi]))) };
        });
      }
      if (p.viz === 'column' && series.length === 1) {
        return columnChart(xs.map((x, j) => ({ value: x, count: series[0].values[j] || 0 })), null, width);
      }
      return seriesChart(xs, series, p.viz, width);
    }
    case 'pivot': {
      const ri = colIndex(meta, p.rows), ci = colIndex(meta, p.cols), vi = colIndex(meta, p.value);
      const triples = rows.map((r) => [cellText(r[ri]), cellText(r[ci]), Number(r[vi]) || 0]);
      return h('div', { class: 'scroll-x' }, pivotTable(foldPivot(triples, isDateType(meta[ri].type), isDateType(meta[ci].type)), () => {}));
    }
    default:
      return null;
  }
}

function exportSQL(sql, format) {
  const form = h('form', { method: 'post', action: '/export', hidden: true },
    h('input', { type: 'hidden', name: 'sql', value: sql }),
    h('input', { type: 'hidden', name: 'format', value: format }));
  document.body.append(form);
  form.submit();
  setTimeout(() => form.remove(), 1000);
}

function renderPanel(p) {
  const wide = p.viz === 'table' || p.viz === 'pivot';
  const card = h('article', { class: `panel-card${wide ? ' wide' : ''}${p.viz === 'stat' ? ' small' : ''}` });
  const body = h('div', { class: 'panel-body' });
  const sqlBox = h('pre', { class: 'sql-box', hidden: true }, p.sql);
  let asTable = false;

  const draw = () => {
    body.replaceChildren();
    if (p.error) {
      body.append(h('div', { class: 'error' }, p.error));
      sqlBox.hidden = false;
      return;
    }
    const chart = asTable ? null : chartFor(p, body.clientWidth || card.clientWidth || 600);
    body.append(chart || miniTable(p.table.meta, p.table.data));
    if (p.table.truncated) body.append(h('p', { class: 'hint' }, `Showing the first ${fmtN(p.table.data.length)} rows.`));
  };

  const menu = h('details', { class: 'menu right' }, h('summary', {}, '⋯'), h('div', { class: 'menu-body' },
    h('button', { type: 'button', class: 'link', onclick: (e) => { sqlBox.hidden = !sqlBox.hidden; e.target.closest('details').open = false; } }, 'Show or hide SQL'),
    p.viz !== 'table' && !p.error ? h('button', { type: 'button', class: 'link', onclick: (e) => { asTable = !asTable; draw(); e.target.closest('details').open = false; } }, 'Switch chart / table') : null,
    h('a', { href: `/sql#${encodeURIComponent(p.sql)}`, target: '_blank', rel: 'noopener' }, 'Open in SQL page'),
    h('button', { type: 'button', class: 'link', onclick: () => exportSQL(p.sql, 'csv') }, 'Export CSV'),
    h('button', { type: 'button', class: 'link', onclick: () => exportSQL(p.sql, 'xlsx') }, 'Export XLSX')));

  // (append() would show a null as the text "null".)
  card.append(...[
    h('header', { class: 'panel-head' }, h('h2', {}, p.title || 'Untitled'), menu),
    sqlBox, body,
    p.note ? h('p', { class: 'hint' }, p.note) : null,
  ].filter(Boolean));
  // Draw once the card is in the page and has a width.
  requestAnimationFrame(draw);
  return card;
}

// --- Asking -----------------------------------------------------------------

(async function main() {
  const form = $('#ask-form'), q = $('#question'), modelSel = $('#model'), btn = $('#ask-btn');
  const steps = $('#steps'), progress = $('#progress'), errBox = $('#ask-error');
  const dash = $('#dash'), panels = $('#panels');
  let cfg, runId = 0, busy = false;

  const showError = (msg) => { errBox.hidden = !msg; errBox.textContent = msg || ''; };

  try { cfg = await api('/api/ask/config'); } catch (e) { showError(e.message); return; }

  modelSel.replaceChildren(...cfg.models.map((m) => h('option', { value: m.key }, m.label)));
  let saved = null;
  try { saved = localStorage.getItem(MODEL_KEY); } catch { /* private mode */ }
  modelSel.value = cfg.models.some((m) => m.key === saved) ? saved : cfg.default_model;
  modelSel.addEventListener('change', () => { try { localStorage.setItem(MODEL_KEY, modelSel.value); } catch { /* ignore */ } });

  const quota = () => {
    const left = Math.max(0, cfg.daily_limit - cfg.used_today);
    $('#quota').textContent = `${fmtN(left)} of ${fmtN(cfg.daily_limit)} questions left today`;
  };
  quota();

  $('#examples').replaceChildren(...EXAMPLES.map((ex) => h('button', {
    type: 'button', class: 'chip', onclick: () => { q.value = ex; q.focus(); },
  }, ex)));

  q.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); form.requestSubmit(); }
  });

  async function ask(question, parent) {
    if (busy || !question.trim()) return;
    busy = true;
    btn.disabled = true;
    showError(null);
    steps.replaceChildren();
    progress.hidden = false;
    progress.open = true;
    $('#progress-summary').textContent = 'Working…';
    const started = Date.now();
    let stepCount = 0, ok = false;

    const handle = (e) => {
      switch (e.type) {
        case 'step': {
          stepCount++;
          const li = h('li', {}, e.text);
          if (e.sql) li.append(h('details', {}, h('summary', {}, 'SQL'), h('pre', { class: 'sql-box' }, e.sql)));
          steps.append(li);
          $('#progress-summary').textContent = `Working… (${Math.round((Date.now() - started) / 1000)} s)`;
          break;
        }
        case 'dashboard':
          dash.hidden = false;
          panels.replaceChildren();
          $('#dash-title').textContent = e.title || 'Answer';
          $('#dash-answer').textContent = e.answer || '';
          $('#dash-meta').textContent = '';
          for (const b of document.querySelectorAll('[data-fb]')) b.setAttribute('aria-pressed', 'false');
          break;
        case 'panel':
          panels.append(renderPanel(e.panel));
          break;
        case 'done': {
          ok = true;
          runId = e.run_id;
          const u = e.usage || {};
          $('#dash-meta').textContent = `${e.model} · ${u.calls} model calls · ${(u.millis / 1000).toFixed(1)} s` +
            (u.cost_usd ? ` · about $${u.cost_usd.toFixed(4)}` : '');
          break;
        }
        case 'error':
          showError(e.error);
          break;
        default:
      }
    };

    try {
      const r = await fetch('/api/ask', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ question, model: modelSel.value, parent_id: parent || 0 }),
      });
      if (!r.ok) {
        let msg = r.statusText;
        try { msg = (await r.json()).error || msg; } catch { /* not JSON */ }
        throw new Error(msg);
      }
      cfg.used_today++;
      quota();
      const reader = r.body.getReader();
      const dec = new TextDecoder();
      let buf = '';
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let nl;
        while ((nl = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, nl).trim();
          buf = buf.slice(nl + 1);
          if (line) handle(JSON.parse(line));
        }
      }
      if (buf.trim()) handle(JSON.parse(buf));
    } catch (e) {
      showError(e.message);
    } finally {
      busy = false;
      btn.disabled = false;
      $('#progress-summary').textContent = `${ok ? 'Done' : 'Stopped'} after ${stepCount} steps, ${Math.round((Date.now() - started) / 1000)} s`;
      progress.open = !ok;
    }
  }

  form.addEventListener('submit', (e) => { e.preventDefault(); ask(q.value, 0); });

  $('#followup-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const f = $('#followup');
    if (!f.value.trim()) return;
    q.value = f.value;
    ask(f.value, runId);
    f.value = '';
    window.scrollTo({ top: 0, behavior: 'smooth' });
  });

  for (const b of document.querySelectorAll('[data-fb]')) {
    b.addEventListener('click', async () => {
      if (!runId) return;
      for (const o of document.querySelectorAll('[data-fb]')) o.setAttribute('aria-pressed', String(o === b));
      try { await api('/api/ask/feedback', { run_id: runId, value: Number(b.dataset.fb) }); } catch { /* not important */ }
    });
  }
})();
