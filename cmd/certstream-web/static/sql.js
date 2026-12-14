// SQL page: a read-only query editor with highlighting and completion.
'use strict';

const KEYWORDS = `SELECT FROM WHERE PREWHERE AND OR NOT IN IS NULL AS ON USING JOIN LEFT RIGHT INNER OUTER FULL CROSS ARRAY
GLOBAL ANY ALL ASOF SEMI ANTI GROUP BY ORDER HAVING LIMIT OFFSET WITH TOTALS ROLLUP CUBE UNION EXCEPT INTERSECT DISTINCT
FINAL SAMPLE SETTINGS FORMAT CASE WHEN THEN ELSE END BETWEEN LIKE ILIKE ASC DESC NULLS FIRST LAST COLLATE INTERVAL
SECOND MINUTE HOUR DAY WEEK MONTH QUARTER YEAR TRUE FALSE SHOW TABLES DATABASES DESCRIBE DESC EXPLAIN EXISTS
OVER PARTITION ROWS RANGE PRECEDING FOLLOWING UNBOUNDED CURRENT ROW WINDOW QUALIFY FILL STEP TO TIES`.split(/\s+/);
const KW = new Set(KEYWORDS);

const esc = (s) => s.replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' })[c]);

// highlight returns HTML for the overlay behind the textarea.
function highlight(src) {
  const re = /(--[^\n]*|\/\*[\s\S]*?(?:\*\/|$))|('(?:[^'\\]|\\[\s\S])*'?)|(`[^`]*`?|"[^"]*"?)|(\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b)|([A-Za-z_]\w*)(?=(\s*\()?)/g;
  let out = '', last = 0, m;
  while ((m = re.exec(src))) {
    out += esc(src.slice(last, m.index));
    const t = esc(m[0]);
    if (m[1]) out += `<span class="c">${t}</span>`;
    else if (m[2]) out += `<span class="s">${t}</span>`;
    else if (m[3]) out += t;
    else if (m[4]) out += `<span class="n">${t}</span>`;
    else if (KW.has(m[5].toUpperCase())) out += `<span class="k">${t}</span>`;
    else if (m[6]) out += `<span class="f">${t}</span>`;
    else out += t;
    last = re.lastIndex;
  }
  return `${out + esc(src.slice(last))}\n`;
}

// caretXY finds the caret's position inside the textarea with a mirror
// element styled the same way.
function caretXY(ta) {
  const cs = getComputedStyle(ta);
  const div = document.createElement('div');
  for (const p of ['fontFamily', 'fontSize', 'fontWeight', 'lineHeight', 'letterSpacing', 'paddingTop', 'paddingLeft', 'paddingRight', 'paddingBottom', 'borderTopWidth', 'borderLeftWidth', 'tabSize', 'boxSizing']) div.style[p] = cs[p];
  div.style.position = 'absolute';
  div.style.visibility = 'hidden';
  div.style.whiteSpace = 'pre-wrap';
  div.style.overflowWrap = 'anywhere';
  div.style.width = `${ta.clientWidth}px`;
  div.textContent = ta.value.slice(0, ta.selectionStart);
  const mark = document.createElement('span');
  mark.textContent = '​';
  div.append(mark);
  ta.parentNode.append(div);
  const xy = { x: mark.offsetLeft, y: mark.offsetTop - ta.scrollTop + parseFloat(cs.lineHeight) };
  div.remove();
  return xy;
}

class Completer {
  constructor(ta, list) {
    this.ta = ta;
    this.list = list;
    this.items = [];
    this.sel = 0;
    this.schema = { dbs: new Map(), funcs: [], db: '' };
  }

  load(s) {
    const dbs = new Map();
    for (const [db, table, name, type, comment] of s.columns || []) {
      if (!dbs.has(db)) dbs.set(db, new Map());
      const t = dbs.get(db);
      if (!t.has(table)) t.set(table, []);
      t.get(table).push({ name, type, comment });
    }
    this.schema = { dbs, db: s.database, funcs: (s.functions || []).map(([name, agg]) => ({ name, agg })) };
  }

  // tablesIn returns the tables a query reads, keyed by name and alias.
  tablesIn(sql) {
    const found = new Map();
    const re = /\b(?:FROM|JOIN)\s+([\w.`"]+)(?:\s+(?:AS\s+)?([A-Za-z_]\w*))?/gi;
    let m;
    while ((m = re.exec(sql))) {
      const ref = m[1].replace(/[`"]/g, '');
      const [db, table] = ref.includes('.') ? ref.split('.', 2) : [this.schema.db, ref];
      const cols = this.schema.dbs.get(db)?.get(table);
      if (!cols) continue;
      found.set(table, cols);
      found.set(`${db}.${table}`, cols);
      if (m[2] && !KW.has(m[2].toUpperCase())) found.set(m[2], cols);
    }
    return found;
  }

  candidates(qual, prefix) {
    const sql = this.ta.value;
    const used = this.tablesIn(sql);
    const out = [];
    const add = (label, kind, detail) => out.push({ label, kind, detail });
    if (qual) {
      if (this.schema.dbs.has(qual)) for (const t of this.schema.dbs.get(qual).keys()) add(t, 'table', qual);
      const cols = used.get(qual) || this.schema.dbs.get(this.schema.db)?.get(qual)
        || (qual.includes('.') && this.schema.dbs.get(qual.split('.')[0])?.get(qual.split('.')[1]));
      if (cols) for (const c of cols) add(c.name, 'column', c.type);
    } else {
      const seen = new Set();
      // Before a FROM names a table, offer the main database's columns.
      const tables = used.size ? used.values() : (this.schema.dbs.get(this.schema.db)?.values() || []);
      for (const cols of tables) for (const c of cols) if (!seen.has(c.name)) { seen.add(c.name); add(c.name, 'column', c.type); }
      for (const t of this.schema.dbs.get(this.schema.db)?.keys() || []) add(t, 'table', this.schema.db);
      for (const db of this.schema.dbs.keys()) add(db, 'database', 'database');
      for (const k of KEYWORDS) add(k, 'keyword', 'keyword');
      for (const f of this.schema.funcs) add(f.name, 'function', f.agg ? 'aggregate' : 'function');
    }
    const p = prefix.toLowerCase();
    const starts = [], contains = [];
    for (const it of out) {
      const l = it.label.toLowerCase();
      if (l.startsWith(p)) starts.push(it); else if (p.length >= 2 && l.includes(p)) contains.push(it);
    }
    const seen = new Set();
    return [...starts, ...contains].filter((it) => {
      const k = `${it.kind}:${it.label}`;
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    }).slice(0, 60);
  }

  // word returns the identifier being typed before the caret.
  word() {
    const before = this.ta.value.slice(0, this.ta.selectionStart);
    const m = /([A-Za-z_][\w]*(?:\.[A-Za-z_]\w*)*\.)?([A-Za-z_]\w*)?$/.exec(before);
    if (!m || (!m[1] && !m[2])) return null;
    // Not inside a string or comment.
    const line = before.slice(before.lastIndexOf('\n') + 1);
    if ((before.match(/'/g) || []).length % 2 || line.includes('--')) return null;
    return { qual: m[1] ? m[1].slice(0, -1) : '', prefix: m[2] || '' };
  }

  update(force) {
    const w = this.word();
    if (!w || (!force && !w.qual && w.prefix.length < 1)) { this.close(); return; }
    this.cur = w;
    this.items = this.candidates(w.qual, w.prefix);
    if (!this.items.length || (this.items.length === 1 && this.items[0].label === w.prefix)) { this.close(); return; }
    this.sel = 0;
    this.render();
  }

  render() {
    this.list.replaceChildren(...this.items.map((it, i) => h('li', {
      role: 'option', 'aria-selected': String(i === this.sel),
      onmousedown: (e) => { e.preventDefault(); this.sel = i; this.accept(); },
    }, h('span', {}, it.label), h('span', { class: 't' }, it.detail))));
    const { x, y } = caretXY(this.ta);
    this.list.style.left = `${Math.min(x, this.ta.clientWidth - 260)}px`;
    this.list.style.top = `${y + 4}px`;
    this.list.hidden = false;
    this.list.children[this.sel]?.scrollIntoView({ block: 'nearest' });
  }

  close() { this.list.hidden = true; this.items = []; }

  get open() { return !this.list.hidden; }

  move(d) {
    this.sel = (this.sel + d + this.items.length) % this.items.length;
    this.render();
  }

  accept() {
    const it = this.items[this.sel];
    if (!it) return;
    const end = this.ta.selectionStart;
    this.ta.setSelectionRange(end - this.cur.prefix.length, end);
    const text = it.kind === 'function' ? `${it.label}(` : it.label;
    // execCommand keeps the browser's undo history; setRangeText does not.
    if (!document.execCommand('insertText', false, text)) this.ta.setRangeText(text, end - this.cur.prefix.length, end, 'end');
    this.close();
    this.ta.dispatchEvent(new Event('input'));
    this.close();
  }
}

(async function main() {
  const ta = $('#sql'), hl = $('#hl');
  const view = new ResultsView({ noun: 'rows', storageKey: 'cw.cols.sql', defaultHidden: [] });
  const comp = new Completer(ta, $('#complete'));
  const runBtn = $('#run');

  let cfg = { sql_rows: 0, export_rows: 0, database: '' };
  api('/api/config').then((c) => { cfg = c; if (!ta.value) ta.placeholder = `SELECT * FROM ${c.database}.certs ORDER BY not_before DESC LIMIT 100`; });
  api('/api/schema').then((s) => comp.load(s)).catch(() => {});

  const paint = () => { hl.innerHTML = highlight(ta.value); hl.parentNode.scrollTop = ta.scrollTop; };
  let typed = false;
  ta.addEventListener('input', () => {
    paint();
    if (typed) comp.update(false);
    typed = false;
  });
  ta.addEventListener('beforeinput', (e) => { typed = e.inputType === 'insertText'; });
  ta.addEventListener('scroll', () => { hl.parentNode.scrollTop = ta.scrollTop; });
  ta.addEventListener('blur', () => setTimeout(() => comp.close(), 150));
  ta.addEventListener('click', () => comp.close());

  ta.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); comp.close(); run(); return; }
    if (e.ctrlKey && e.key === ' ') { e.preventDefault(); comp.update(true); return; }
    if (comp.open) {
      if (e.key === 'ArrowDown') { e.preventDefault(); comp.move(1); return; }
      if (e.key === 'ArrowUp') { e.preventDefault(); comp.move(-1); return; }
      if (e.key === 'Escape') { e.preventDefault(); comp.close(); return; }
      if (e.key === 'Tab' || (e.key === 'Enter' && comp.items[comp.sel]?.label !== comp.cur.prefix)) { e.preventDefault(); comp.accept(); return; }
    }
    if (e.key === 'Tab' && !e.shiftKey) {
      e.preventDefault();
      document.execCommand('insertText', false, '    ');
    }
  });

  const HKEY = 'cw.sql.history';
  const history = () => { try { return JSON.parse(localStorage.getItem(HKEY) || '[]'); } catch { return []; } };
  const remember = (sql) => {
    const list = [sql, ...history().filter((s) => s !== sql)].slice(0, 30);
    try { localStorage.setItem(HKEY, JSON.stringify(list)); } catch { /* private mode */ }
    renderHistory();
  };
  const renderHistory = () => {
    const list = history();
    $('#history-list').replaceChildren(...(list.length ? list.map((s) => h('button', {
      type: 'button', class: 'link', title: s,
      onclick: (e) => { e.target.closest('details').open = false; ta.value = s; paint(); ta.focus(); },
    }, s.replace(/\s+/g, ' '))) : [h('span', { class: 'hint' }, 'Queries you run appear here.')]));
  };
  renderHistory();

  let running = null;
  async function run() {
    // With text selected, only the selection runs.
    const sel = ta.value.slice(ta.selectionStart, ta.selectionEnd);
    const sql = (sel.trim() ? sel : ta.value).trim();
    if (!sql) return;
    running?.abort();
    running = new AbortController();
    runBtn.disabled = true;
    view.root.hidden = false;
    view.setError(null);
    view.status.textContent = 'Running…';
    remember(sql);
    window.history.replaceState(null, '', `#${encodeURIComponent(sql)}`);
    try {
      const t = await api('/api/sql', { sql }, running.signal);
      const note = t.truncated ? `first ${fmtN(t.data.length)} rows only (the limit here)` : null;
      view.show(new LocalSource(t.meta, t.data, {
        elapsed: t.elapsed, note,
        exportFields: () => ({ sql }),
        exportHint: `Runs the query again and downloads up to ${fmtN(cfg.export_rows)} rows. The table's filter and sort are not applied.`,
      }));
      if (!t.meta.length) view.status.textContent = 'The query returned no columns.';
    } catch (e) {
      if (e.name === 'AbortError') return;
      view.root.hidden = false;
      view.status.textContent = '';
      view.thead.replaceChildren();
      view.tbody.replaceChildren();
      view.setError(e);
    } finally {
      runBtn.disabled = false;
    }
  }

  $('#sql-form').addEventListener('submit', (e) => { e.preventDefault(); run(); });

  if (location.hash.length > 1) {
    try { ta.value = decodeURIComponent(location.hash.slice(1)); } catch { /* bad link */ }
    paint();
    if (ta.value.trim()) run();
  }
  paint();
})();
