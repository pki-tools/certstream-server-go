// Shared results view: a sortable, filterable table that loads more rows
// as it is scrolled, with a summary chart, a pivot table and exports.
// A "source" supplies the data: the search page's runs each operation in
// ClickHouse over the whole result; the SQL page's works on loaded rows.
'use strict';

const $ = (sel, root = document) => root.querySelector(sel);

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k === 'class') el.className = v;
    else if (k === 'text') el.textContent = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

const fmtN = (n) => Number(n).toLocaleString('en-US');

async function api(path, body, signal) {
  const opt = body === undefined ? { signal } : {
    method: 'POST', signal,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  };
  const r = await fetch(path, opt);
  let data;
  try { data = await r.json(); } catch { throw new Error(`${r.status} ${r.statusText}`); }
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}

const isNumType = (t) => /^(Nullable\()?(LowCardinality\()?(U?Int|Float|Decimal)/.test(t || '');
const isDateType = (t) => /^(Nullable\()?(LowCardinality\()?Date/.test(t || '');

// cellText is the plain-text form of a value, as filters and charts see it.
function cellText(v) {
  if (v == null) return '';
  if (Array.isArray(v)) return v.map(cellText).join(', ');
  if (typeof v === 'object') return JSON.stringify(v);
  return String(v);
}

// quoteTerm writes field:value for the filter box.
function quoteTerm(field, value) {
  const v = String(value);
  return `${field}:${/[\s"]/.test(v) || v === '' ? `"${v.replace(/"/g, '')}"` : v}`;
}

// splitFilter splits a filter on spaces outside double quotes.
function splitFilter(s) {
  const out = [];
  let cur = '', quote = false;
  for (const ch of s) {
    if (ch === '"') { quote = !quote; cur += ch; } else if (/\s/.test(ch) && !quote) { if (cur) out.push(cur); cur = ''; } else cur += ch;
  }
  if (cur) out.push(cur);
  return out;
}

const unquote = (s) => (s.length >= 2 && s[0] === '"' && s.at(-1) === '"' ? s.slice(1, -1) : s.replace(/"/g, ''));

// --- Tooltip --------------------------------------------------------------

const tip = {
  el: null,
  show(text, ev) {
    if (!this.el) { this.el = h('div', { class: 'tip', role: 'tooltip' }); document.body.append(this.el); }
    this.el.textContent = text;
    this.el.hidden = false;
    const x = Math.min(ev.clientX + 12, window.innerWidth - this.el.offsetWidth - 8);
    this.el.style.left = `${x}px`;
    this.el.style.top = `${ev.clientY + 14}px`;
  },
  hide() { if (this.el) this.el.hidden = true; },
};

// --- Charts ---------------------------------------------------------------

// barList draws counts per category as horizontal bars, largest first.
function barList(items, onPick) {
  const max = Math.max(1, ...items.map((i) => i.count));
  const grid = h('div', { class: 'bars' });
  for (const it of items) {
    const label = it.value === '' ? '(empty)' : it.value;
    const fill = h('div', { class: 'fill' });
    fill.style.width = `${(100 * it.count) / max}%`;
    grid.append(
      h('div', { class: 'label', title: label }, label),
      h('div', onPick ? {
        class: 'track', role: 'button', tabindex: 0, 'aria-label': `${label}: ${fmtN(it.count)}`,
        onclick: () => onPick(it.value),
        onkeydown: (e) => { if (e.key === 'Enter') onPick(it.value); },
      } : { class: 'track static' }, fill),
      h('div', { class: 'val' }, fmtN(it.count)),
    );
  }
  return grid;
}

// columnChart draws counts over time as columns, oldest on the left.
function columnChart(items, onPick, width) {
  const ns = 'http://www.w3.org/2000/svg';
  const W = Math.max(width || 0, 300), H = 220, left = 56, bottom = 22, top = 8;
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  svg.setAttribute('class', 'chart');
  svg.setAttribute('role', 'img');
  const mk = (tag, attrs, text) => {
    const el = document.createElementNS(ns, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    if (text != null) el.textContent = text;
    svg.append(el);
    return el;
  };

  const max = niceMax(Math.max(1, ...items.map((i) => i.count)));
  const plotH = H - bottom - top;
  const base = H - bottom;
  for (const f of [0, 0.5, 1]) {
    const y = base - f * plotH;
    mk('line', { class: 'grid', x1: left, x2: W, y1: y, y2: y });
    mk('text', { class: 'axis', x: left - 6, y: y + 4, 'text-anchor': 'end' }, compact(max * f));
  }

  const n = items.length;
  const step = (W - left) / Math.max(n, 1);
  const gap = step > 6 ? 2 : 0;
  // Columns stay slim when there are only a few periods.
  const w = Math.min(Math.max(step - gap, 0.5), 48);
  items.forEach((it, i) => {
    const x = left + i * step + (step - w) / 2;
    const hgt = (it.count / max) * plotH;
    const y = base - hgt;
    const r = Math.min(4, w / 2, hgt);
    const d = `M${x},${base}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${base}Z`;
    const p = mk('path', { class: 'col', d });
    // A taller invisible target makes thin columns easy to hover.
    const hit = mk('rect', { x: left + i * step, y: top, width: step, height: plotH, fill: 'transparent' });
    for (const el of [p, hit]) {
      el.addEventListener('mousemove', (e) => tip.show(`${it.value}: ${fmtN(it.count)}`, e));
      el.addEventListener('mouseleave', () => tip.hide());
      if (onPick) {
        el.addEventListener('click', () => onPick(it.value));
        el.style.cursor = 'pointer';
      }
    }
  });

  for (const i of axisTicks(n, W)) {
    if (!items[i]) continue;
    const anchor = i === 0 ? 'start' : i === n - 1 ? 'end' : 'middle';
    const x = i === 0 ? left : i === n - 1 ? W : left + (i + 0.5) * step;
    mk('text', { class: 'axis', x, y: H - 6, 'text-anchor': anchor }, axisLabel(items[i].value));
  }
  svg.setAttribute('aria-label', `Column chart of ${n} periods`);
  return svg;
}

// seriesChart draws several series over the same x values: a line chart,
// or stacked columns. xs are the x labels in order; each series has one
// value (or null) per x. Colours come from the --s1..--s8 palette, with a
// legend, and hovering shows every series' value at that x.
function seriesChart(xs, series, kind, width) {
  const ns = 'http://www.w3.org/2000/svg';
  const W = Math.max(width || 0, 300), H = 240, left = 56, bottom = 22, top = 10;
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  svg.setAttribute('class', 'chart');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', `${kind === 'line' ? 'Line' : 'Stacked column'} chart of ${series.map((s) => s.name).join(', ')}`);
  const mk = (tag, attrs, text) => {
    const el = document.createElementNS(ns, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    if (text != null) el.textContent = text;
    svg.append(el);
    return el;
  };
  const color = (i) => `var(--s${(i % 8) + 1})`;

  const n = xs.length;
  const totals = xs.map((_, j) => series.reduce((a, s) => a + (s.values[j] || 0), 0));
  const peak = kind === 'line' ? Math.max(1, ...series.flatMap((s) => s.values.filter((v) => v != null))) : Math.max(1, ...totals);
  const max = niceMax(peak);
  const plotH = H - bottom - top, base = H - bottom;
  for (const f of [0, 0.5, 1]) {
    const y = base - f * plotH;
    mk('line', { class: 'grid', x1: left, x2: W, y1: y, y2: y });
    mk('text', { class: 'axis', x: left - 6, y: y + 4, 'text-anchor': 'end' }, compact(max * f));
  }
  const step = (W - left) / Math.max(n, 1);
  const cx = (j) => left + (j + 0.5) * step;
  const cy = (v) => base - (v / max) * plotH;

  if (kind === 'line') {
    series.forEach((s, i) => {
      let d = '';
      s.values.forEach((v, j) => {
        if (v == null) return;
        d += `${d && s.values[j - 1] != null ? 'L' : 'M'}${cx(j)},${cy(v)}`;
      });
      const path = mk('path', { d, fill: 'none', 'stroke-width': 2, 'stroke-linejoin': 'round', 'stroke-linecap': 'round' });
      path.style.stroke = color(i);
      if (n <= 31) {
        s.values.forEach((v, j) => {
          if (v == null) return;
          const c = mk('circle', { cx: cx(j), cy: cy(v), r: 4, 'stroke-width': 2 });
          c.style.fill = color(i);
          c.style.stroke = 'var(--bg)';
        });
      }
    });
  } else {
    const w = Math.min(Math.max(step - 2, 0.5), 48);
    xs.forEach((_, j) => {
      let y = base;
      series.forEach((s, i) => {
        const v = s.values[j] || 0;
        if (!v) return;
        const hgt = (v / max) * plotH;
        y -= hgt;
        // The surface-coloured outline leaves a gap between segments.
        const r = mk('rect', { x: cx(j) - w / 2, y, width: w, height: hgt, 'stroke-width': 1 });
        r.style.fill = color(i);
        r.style.stroke = 'var(--bg)';
      });
    });
  }

  // Hover: a guide line and every series' value at the nearest x.
  const guide = mk('line', { class: 'guide', y1: top, y2: base, x1: 0, x2: 0, visibility: 'hidden' });
  xs.forEach((x, j) => {
    const hit = mk('rect', { x: left + j * step, y: top, width: step, height: plotH, fill: 'transparent' });
    hit.addEventListener('mousemove', (e) => {
      guide.setAttribute('x1', cx(j));
      guide.setAttribute('x2', cx(j));
      guide.setAttribute('visibility', 'visible');
      const parts = series.map((s) => `${s.name}: ${s.values[j] == null ? '–' : fmtN(s.values[j])}`);
      if (kind !== 'line' && series.length > 1) parts.push(`total: ${fmtN(totals[j])}`);
      tip.show(`${x}\n${parts.join('\n')}`, e);
    });
    hit.addEventListener('mouseleave', () => { tip.hide(); guide.setAttribute('visibility', 'hidden'); });
  });

  for (const j of axisTicks(n, W)) {
    if (xs[j] == null) continue;
    const anchor = j === 0 ? 'start' : j === n - 1 ? 'end' : 'middle';
    const x = j === 0 ? left : j === n - 1 ? W : cx(j);
    mk('text', { class: 'axis', x, y: H - 6, 'text-anchor': anchor }, axisLabel(xs[j]));
  }

  const wrap = h('div', {}, svg);
  if (series.length > 1) {
    wrap.append(h('div', { class: 'legend' }, series.map((s, i) => {
      const sw = h('span', { class: 'swatch' });
      sw.style.background = color(i);
      return h('span', { class: 'item' }, sw, s.name === '' ? '(empty)' : s.name);
    })));
  }
  return wrap;
}

// longToSeries turns rows of (x, series, value) into x labels and at most
// eight series, the largest seven and "Other".
function longToSeries(rows, xi, si, vi) {
  const xs = [...new Set(rows.map((r) => cellText(r[xi])))].sort();
  const xIndex = new Map(xs.map((x, j) => [x, j]));
  const totals = new Map();
  for (const r of rows) {
    const k = cellText(r[si]);
    totals.set(k, (totals.get(k) || 0) + (Number(r[vi]) || 0));
  }
  let names = [...totals.keys()].sort((a, b) => totals.get(b) - totals.get(a));
  const other = names.length > 8;
  if (other) names = names.slice(0, 7);
  const idx = new Map(names.map((k, i) => [k, i]));
  const series = names.map((name) => ({ name, values: xs.map(() => null) }));
  if (other) series.push({ name: 'Other', values: xs.map(() => null) });
  for (const r of rows) {
    const i = idx.has(cellText(r[si])) ? idx.get(cellText(r[si])) : series.length - 1;
    const j = xIndex.get(cellText(r[xi]));
    series[i].values[j] = (series[i].values[j] || 0) + (Number(r[vi]) || 0);
  }
  return { xs, series };
}

// axisTicks picks which x labels to draw: first, middle and last, or on a
// narrow chart only first and last, so they do not overlap.
function axisTicks(n, width) {
  if (n <= 1) return [0];
  return width < 560 ? [0, n - 1] : [0, Math.floor((n - 1) / 2), n - 1];
}

// axisLabel shortens "2026-11-12 16:00:00" to "11-12 16:00".
function axisLabel(v) {
  const s = String(v);
  return /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(s) ? s.slice(5, 16) : s;
}

function niceMax(v) {
  const p = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

function compact(v) {
  if (v >= 1e9) return `${+(v / 1e9).toFixed(1)}B`;
  if (v >= 1e6) return `${+(v / 1e6).toFixed(1)}M`;
  if (v >= 1e3) return `${+(v / 1e3).toFixed(1)}k`;
  return String(+v.toFixed(1));
}

function pivotTable(p, onPick) {
  const max = Math.max(1, ...p.cells.flat());
  const t = h('table', { class: 'pivot' });
  t.append(h('thead', {}, h('tr', {}, h('th', {}, ''), p.cols.map((c) => h('th', { title: c }, c === '' ? '(empty)' : c)), h('th', {}, 'Total'))));
  const body = h('tbody');
  p.rows.forEach((r, i) => {
    const tr = h('tr', {}, h('th', { title: r }, r === '' ? '(empty)' : r));
    p.cols.forEach((c, j) => {
      const v = p.cells[i][j];
      const td = h('td', {
        class: v ? '' : 'zero',
        title: `${r || '(empty)'} · ${c || '(empty)'}: ${fmtN(v)}`,
        onclick: () => onPick(r, c),
      }, v ? fmtN(v) : '·');
      if (v) td.style.background = `rgba(var(--heat), ${(0.06 + 0.5 * (v / max)).toFixed(3)})`;
      tr.append(td);
    });
    tr.append(h('td', { class: 'total' }, fmtN(p.row_totals[i])));
    body.append(tr);
  });
  body.append(h('tr', {}, h('th', {}, 'Total'), p.col_totals.map((v) => h('td', { class: 'total' }, fmtN(v))), h('td', { class: 'total' }, fmtN(p.total))));
  t.append(body);
  const wrap = h('div', {}, t);
  if (p.truncated) wrap.append(h('p', { class: 'hint' }, 'Too many combinations to count them all; totals are partial.'));
  return wrap;
}

// foldPivot builds a pivot from [row, col, count] triples, keeping the
// largest rows and columns (the latest for dates) and adding the rest up
// as "Other". It matches the server's version.
function foldPivot(triples, rowTime, colTime) {
  const rt = new Map(), ct = new Map();
  let total = 0;
  for (const [r, c, n] of triples) {
    rt.set(r, (rt.get(r) || 0) + n);
    ct.set(c, (ct.get(c) || 0) + n);
    total += n;
  }
  const top = (m, n, byValue) => {
    const keys = [...m.keys()];
    if (byValue) return keys.sort().slice(-n);
    return keys.sort((a, b) => m.get(b) - m.get(a) || (a < b ? -1 : 1)).slice(0, n);
  };
  const rows = top(rt, 30, rowTime), cols = top(ct, 12, colTime);
  const ri = new Map(rows.map((k, i) => [k, i])), ci = new Map(cols.map((k, i) => [k, i]));
  if (rt.size > rows.length) rows.push('Other');
  if (ct.size > cols.length) cols.push('Other');
  const cells = rows.map(() => cols.map(() => 0));
  const rowT = rows.map(() => 0), colT = cols.map(() => 0);
  for (const [r, c, n] of triples) {
    const x = ri.has(r) ? ri.get(r) : rows.length - 1;
    const y = ci.has(c) ? ci.get(c) : cols.length - 1;
    cells[x][y] += n; rowT[x] += n; colT[y] += n;
  }
  return { rows, cols, cells, row_totals: rowT, col_totals: colT, total };
}

// --- Results view ---------------------------------------------------------

class ResultsView {
  // opts: noun (e.g. "certificates"), storageKey, defaultHidden (column
  // names), renderers ({column: (value, row, meta) => node|string}),
  // detail ((row, meta) => node), exportHint.
  constructor(opts) {
    this.opts = opts;
    this.root = $('#results');
    this.thead = $('#table thead');
    this.tbody = $('#table tbody');
    this.status = $('#status');
    this.errorEl = $('#error');
    this.filterEl = $('#filter');
    this.moreBtn = $('#btn-more');
    this.state = { sort: '', desc: true, filter: '' };
    this.meta = [];
    this.rows = [];
    this.done = true;
    this.loading = false;
    this.gen = 0;
    this.hidden = this.loadHidden();

    let timer;
    this.filterEl.addEventListener('input', () => {
      clearTimeout(timer);
      timer = setTimeout(() => this.setFilter(this.filterEl.value), this.source?.local ? 120 : 450);
    });
    this.filterEl.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { clearTimeout(timer); this.setFilter(this.filterEl.value); }
    });

    this.moreBtn.addEventListener('click', () => this.loadMore());
    new IntersectionObserver((entries) => {
      if (entries.some((e) => e.isIntersecting)) this.loadMore();
    // The viewport is the root: on a phone the page scrolls rather than the
    // table, and the table's own scrolling still clips what counts as seen.
    }, { rootMargin: '600px' }).observe($('#more'));
    if (opts.cards) $('#table').classList.add('cards');

    this.panelToggle('#btn-summary', '#summary', () => this.refreshSummary());
    this.panelToggle('#btn-pivot', '#pivot', () => this.refreshPivot());
    $('#sum-dim').addEventListener('change', () => this.refreshSummary());
    $('#piv-row').addEventListener('change', () => this.refreshPivot());
    $('#piv-col').addEventListener('change', () => this.refreshPivot());

    for (const b of document.querySelectorAll('[data-export]')) {
      b.addEventListener('click', () => { b.closest('details').open = false; this.exportAs(b.dataset.export); });
    }
    document.addEventListener('click', (e) => {
      for (const d of document.querySelectorAll('details.menu[open]')) if (!d.contains(e.target)) d.open = false;
    });
  }

  panelToggle(btnSel, panelSel, refresh) {
    const btn = $(btnSel), panel = $(panelSel);
    btn.addEventListener('click', () => {
      const on = panel.hidden;
      panel.hidden = !on;
      btn.setAttribute('aria-pressed', String(on));
      if (on) refresh();
    });
  }

  // show starts a new result from source, resetting sort and filter.
  show(source) {
    this.source = source;
    this.state = { sort: source.defaultSort || '', desc: true, filter: '' };
    this.filterEl.value = '';
    this.root.hidden = false;
    $('#export-hint').textContent = source.exportHint || '';
    this.reload();
  }

  setFilter(f) {
    f = f.trim();
    if (f === this.state.filter) return;
    this.state.filter = f;
    this.reload();
  }

  addFilter(term) {
    const f = this.filterEl.value.trim();
    if (splitFilter(f).includes(term)) return;
    this.filterEl.value = f ? `${f} ${term}` : term;
    this.setFilter(this.filterEl.value);
  }

  setError(err) {
    this.errorEl.hidden = !err;
    this.errorEl.textContent = err ? err.message || String(err) : '';
  }

  async reload() {
    this.abort?.abort();
    this.abort = new AbortController();
    const gen = ++this.gen;
    this.rows = [];
    this.done = false;
    this.loading = false;
    this.total = null;
    this.setError(null);
    this.tbody.replaceChildren();
    $('#wrap').scrollTop = 0;
    this.status.textContent = 'Loading…';
    await this.loadMore(true);
    if (gen !== this.gen) return;
    this.count(gen);
    if (!$('#summary').hidden) this.refreshSummary();
    if (!$('#pivot').hidden) this.refreshPivot();
  }

  async loadMore(first) {
    if (this.loading || this.done || (!first && !this.rows.length)) return;
    this.loading = true;
    const gen = this.gen;
    try {
      const page = await this.source.load({ ...this.state, offset: this.rows.length }, this.abort.signal);
      if (gen !== this.gen) return;
      if (first || !this.meta.length) {
        this.meta = page.meta;
        this.renderHead();
        this.fillDims();
      }
      this.done = page.done;
      const start = this.rows.length;
      this.rows.push(...page.rows);
      this.appendRows(page.rows, start);
      this.renderStatus(page);
    } catch (e) {
      if (gen !== this.gen || e.name === 'AbortError') return;
      this.done = true;
      this.setError(e);
      this.status.textContent = '';
    } finally {
      if (gen === this.gen) {
        this.loading = false;
        this.moreBtn.hidden = this.done;
      }
    }
  }

  async count(gen) {
    if (!this.source.count) return;
    if (this.done) { this.total = this.rows.length; this.renderStatus(); return; }
    try {
      const n = await this.source.count(this.state, this.abort.signal);
      if (gen !== this.gen) return;
      this.total = n;
      this.renderStatus();
    } catch (e) {
      if (gen === this.gen && e.name !== 'AbortError') { this.total = -1; this.renderStatus(); }
    }
  }

  renderStatus(page) {
    if (page) this.lastPage = page;
    const p = this.lastPage || {};
    const parts = [];
    const noun = this.opts.noun;
    if (this.total != null && this.total >= 0) parts.push(h('span', {}, h('strong', {}, fmtN(this.total)), ` ${noun}`));
    else if (this.total === -1) parts.push(`${noun}: count timed out`);
    else if (this.done) parts.push(h('span', {}, h('strong', {}, fmtN(this.rows.length)), ` ${noun}`));
    else parts.push(`counting ${noun}…`);
    if (p.subject) parts.push(h('span', {}, 'for ', h('strong', { class: 'mono' }, p.subject)));
    if (!this.done || (this.total != null && this.total > this.rows.length)) parts.push(`showing ${fmtN(this.rows.length)}`);
    if (p.note) parts.push(p.note);
    if (this.state.filter) parts.push('filtered');
    if (p.elapsed != null) parts.push(`${p.elapsed.toFixed(2)} s`);
    this.status.replaceChildren(...parts.flatMap((x, i) => (i ? [' · ', x] : [x])));
  }

  visible() {
    const omit = new Set(this.opts.omit || []);
    return this.meta.map((m, i) => i).filter((i) => !this.hidden.has(this.meta[i].name) && !omit.has(this.meta[i].name));
  }

  loadHidden() {
    try {
      const v = JSON.parse(localStorage.getItem(this.opts.storageKey) || 'null');
      return new Set(Array.isArray(v) ? v : this.opts.defaultHidden || []);
    } catch { return new Set(this.opts.defaultHidden || []); }
  }

  saveHidden() {
    try { localStorage.setItem(this.opts.storageKey, JSON.stringify([...this.hidden])); } catch { /* private mode */ }
  }

  renderHead() {
    const tr = h('tr');
    for (const i of this.visible()) {
      const m = this.meta[i];
      const sorted = this.state.sort === m.name;
      tr.append(h('th', {
        class: isNumType(m.type) ? 'num' : '',
        title: `${m.name} (${m.type}). Click to sort.`,
        'aria-sort': sorted ? (this.state.desc ? 'descending' : 'ascending') : false,
        onclick: () => this.sortBy(m.name),
      }, this.label(m.name), sorted ? h('span', { class: 'dir' }, this.state.desc ? '▼' : '▲') : null));
    }
    this.thead.replaceChildren(tr);

    const list = $('#collist');
    const omit = new Set(this.opts.omit || []);
    list.replaceChildren(...this.meta.filter((m) => !omit.has(m.name)).map((m) => h('label', {},
      h('input', {
        type: 'checkbox', checked: !this.hidden.has(m.name),
        onchange: (e) => {
          if (e.target.checked) this.hidden.delete(m.name); else this.hidden.add(m.name);
          this.saveHidden();
          this.renderHead();
          this.tbody.replaceChildren();
          this.appendRows(this.rows, 0);
        },
      }), this.label(m.name))));
  }

  label(name) { return (this.opts.labels || {})[name] || name; }

  sortBy(name) {
    if (this.state.sort === name) this.state.desc = !this.state.desc;
    else {
      const t = this.meta.find((m) => m.name === name)?.type;
      this.state.sort = name;
      this.state.desc = isNumType(t) || isDateType(t);
    }
    this.reload();
  }

  appendRows(rows, start) {
    const vis = this.visible();
    const frag = document.createDocumentFragment();
    rows.forEach((row, k) => {
      const tr = h('tr', { class: 'row', 'data-i': start + k });
      for (const i of vis) tr.append(this.cell(row[i], row, this.meta[i]));
      tr.addEventListener('click', (e) => {
        if (e.target.closest('a') || window.getSelection().toString()) return;
        // A row that identifies a certificate opens its details.
        const key = typeof certKeyFromRow === 'function' && certKeyFromRow(this.meta, row);
        if (key) openCert(key);
        else this.toggleDetail(tr, row, vis.length);
      });
      frag.append(tr);
    });
    this.tbody.append(frag);
  }

  cell(v, row, m) {
    const r = (this.opts.renderers || {})[m.name];
    // data-label and the column class let narrow screens show rows as cards.
    const td = h('td', { 'data-label': this.label(m.name), class: `c-${m.name}` });
    if (isNumType(m.type)) td.classList.add('num');
    if (v == null) { td.className += ' empty'; td.textContent = 'NULL'; return td; }
    if (r) {
      const out = r(v, row, this.meta, td);
      if (out != null) td.append(out instanceof Node ? out : document.createTextNode(String(out)));
      return td;
    }
    const s = cellText(v);
    td.textContent = s;
    if (s.length > 40) td.title = s.length > 2000 ? `${s.slice(0, 2000)}…` : s;
    if (isDateType(m.type) || typeof v === 'object') td.classList.add('mono');
    return td;
  }

  toggleDetail(tr, row, span) {
    const next = tr.nextElementSibling;
    if (next && next.classList.contains('detail')) { next.remove(); tr.classList.remove('open'); return; }
    tr.classList.add('open');
    const node = this.opts.detail ? this.opts.detail(row, this.meta) : defaultDetail(row, this.meta);
    tr.after(h('tr', { class: 'detail' }, h('td', { colspan: span }, node)));
  }

  fillDims() {
    const dims = this.source.dims(this.meta);
    const fill = (sel, pick) => {
      const s = $(sel), prev = s.value;
      s.replaceChildren(...dims.map((d) => h('option', { value: d.id }, d.label)));
      s.value = dims.some((d) => d.id === prev) ? prev : (dims[pick] || dims[0] || {}).id || '';
    };
    fill('#sum-dim', 0);
    fill('#piv-row', 0);
    fill('#piv-col', Math.min(1, dims.length - 1));
  }

  async refreshSummary() {
    const body = $('#sum-body');
    const dimId = $('#sum-dim').value;
    const dim = this.source.dims(this.meta).find((d) => d.id === dimId);
    if (!dim) { body.replaceChildren(h('p', { class: 'hint' }, 'Nothing to summarise.')); return; }
    body.replaceChildren(h('p', { class: 'hint' }, 'Counting…'));
    const gen = this.gen;
    try {
      const s = await this.source.summary(this.state, dimId, this.abort.signal);
      if (gen !== this.gen || $('#sum-dim').value !== dimId) return;
      const pick = (v) => this.addFilter(quoteTerm(dim.id, v));
      let items = s.items;
      const chart = dim.time ? columnChart([...items].sort((a, b) => (a.value < b.value ? -1 : 1)), pick, body.clientWidth) : barList(items.slice(0, 50), pick);
      const note = s.groups > items.length || (!dim.time && items.length > 50)
        ? h('p', { class: 'hint' }, `Showing ${dim.time ? 'the latest' : 'the largest'} ${fmtN(dim.time ? items.length : Math.min(50, items.length))} of ${fmtN(s.groups)} values.`)
        : null;
      body.replaceChildren(chart, note || '');
    } catch (e) {
      if (gen === this.gen && e.name !== 'AbortError') body.replaceChildren(h('div', { class: 'error' }, e.message));
    }
  }

  async refreshPivot() {
    const body = $('#piv-body');
    const r = $('#piv-row').value, c = $('#piv-col').value;
    if (!r || !c) { body.replaceChildren(); return; }
    body.replaceChildren(h('p', { class: 'hint' }, 'Counting…'));
    const gen = this.gen;
    try {
      const p = await this.source.pivot(this.state, r, c, this.abort.signal);
      if (gen !== this.gen) return;
      body.replaceChildren(pivotTable(p, (rv, cv) => {
        if (rv !== 'Other') this.addFilter(quoteTerm(r, rv));
        if (cv !== 'Other' && c !== r) this.addFilter(quoteTerm(c, cv));
      }));
    } catch (e) {
      if (gen === this.gen && e.name !== 'AbortError') body.replaceChildren(h('div', { class: 'error' }, e.message));
    }
  }

  exportAs(format) {
    if (!this.source) return;
    const form = h('form', { method: 'post', action: '/export', hidden: true });
    const fields = { ...this.source.exportFields(this.state), format };
    for (const [k, v] of Object.entries(fields)) form.append(h('input', { type: 'hidden', name: k, value: v }));
    document.body.append(form);
    form.submit();
    // Removing the form at once can cancel the submission in some browsers.
    setTimeout(() => form.remove(), 1000);
  }
}

function defaultDetail(row, meta) {
  const dl = h('dl', { class: 'kv' });
  meta.forEach((m, i) => dl.append(h('dt', {}, m.name), h('dd', {}, row[i] == null ? 'NULL' : cellText(row[i]))));
  return dl;
}

// LocalSource serves rows already in the browser (the SQL page).
class LocalSource {
  constructor(meta, rows, opts) {
    this.meta = meta;
    this.all = rows;
    this.local = true;
    this.opts = opts || {};
    this.exportHint = opts.exportHint;
  }

  dims(meta) {
    return meta.map((m) => ({ id: m.name, label: m.name, time: isDateType(m.type) }));
  }

  filtered(state) {
    let rows = this.all;
    const terms = splitFilter(state.filter || '');
    if (terms.length) {
      const names = new Map(this.meta.map((m, i) => [m.name, i]));
      const tests = terms.map((t) => {
        let neg = false;
        if (t.startsWith('-') && t.length > 1) { neg = true; t = t.slice(1); }
        const k = t.indexOf(':');
        let f;
        if (k > 0 && names.has(t.slice(0, k))) {
          const i = names.get(t.slice(0, k)), v = unquote(t.slice(k + 1)).toLowerCase();
          f = (row) => cellText(row[i]).toLowerCase() === v;
        } else {
          const w = unquote(t).toLowerCase();
          f = (row) => row.some((c) => cellText(c).toLowerCase().includes(w));
        }
        return neg ? (row) => !f(row) : f;
      });
      rows = rows.filter((row) => tests.every((f) => f(row)));
    }
    if (state.sort) {
      const i = this.meta.findIndex((m) => m.name === state.sort);
      if (i >= 0) {
        const num = isNumType(this.meta[i].type);
        const key = (r) => (r[i] == null ? null : num ? Number(r[i]) : cellText(r[i]));
        const dir = state.desc ? -1 : 1;
        rows = [...rows].sort((a, b) => {
          const x = key(a), y = key(b);
          if (x === y) return 0;
          if (x === null) return 1;
          if (y === null) return -1;
          return (x < y ? -1 : 1) * dir;
        });
      }
    }
    return rows;
  }

  async load(state) {
    if (state.offset === 0 || !this.cache || this.cacheKey !== `${state.filter}|${state.sort}|${state.desc}`) {
      this.cache = this.filtered(state);
      this.cacheKey = `${state.filter}|${state.sort}|${state.desc}`;
    }
    const rows = this.cache.slice(state.offset, state.offset + 500);
    return {
      meta: this.meta, rows,
      done: state.offset + rows.length >= this.cache.length,
      elapsed: this.opts.elapsed, note: this.opts.note,
    };
  }

  async count(state) {
    return this.cacheKey === `${state.filter}|${state.sort}|${state.desc}` ? this.cache.length : this.filtered(state).length;
  }

  async summary(state, dim) {
    const i = this.meta.findIndex((m) => m.name === dim);
    const counts = new Map();
    for (const r of this.filtered({ ...state, sort: '' })) {
      const v = cellText(r[i]);
      counts.set(v, (counts.get(v) || 0) + 1);
    }
    const time = isDateType(this.meta[i].type);
    let items = [...counts].map(([value, count]) => ({ value, count }));
    items.sort(time ? (a, b) => (a.value < b.value ? 1 : -1) : (a, b) => b.count - a.count);
    return { items: items.slice(0, time ? 400 : 100), groups: items.length };
  }

  async pivot(state, r, c) {
    const ri = this.meta.findIndex((m) => m.name === r), ci = this.meta.findIndex((m) => m.name === c);
    const m = new Map();
    for (const row of this.filtered({ ...state, sort: '' })) {
      const k = JSON.stringify([cellText(row[ri]), cellText(row[ci])]);
      m.set(k, (m.get(k) || 0) + 1);
    }
    const triples = [...m].map(([k, n]) => [...JSON.parse(k), n]);
    return foldPivot(triples, isDateType(this.meta[ri].type), isDateType(this.meta[ci].type));
  }

  exportFields() { return this.opts.exportFields(); }
}
