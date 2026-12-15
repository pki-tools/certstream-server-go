// Search page: looks certificates up by name, domain, organisation or CA.
'use strict';

const HINTS = {
  fqdn: ['www.example.com', 'One name exactly. Wildcard certificates covering it are included; search *.example.com for the wildcard alone.'],
  domain: ['example.com', 'A registrable domain. Without subdomains, certificates naming exactly that domain; with them, every name under it.'],
  org: ['Acme Corporation', 'Organisations whose name contains this, ignoring case. Put the name in "quotes" to match it exactly, which is faster.'],
  ca: ["Let's Encrypt", 'CA owners or issuing CA names containing this. Large CAs have millions of certificates: sorting on columns other than Issued reads them all.'],
};

const LABELS = {
  not_before: 'Issued', not_after: 'Expires', subject_cn: 'Common name', sans: 'Names', san_count: 'Names #',
  subject_o: 'Organisation', subject_c: 'Country', subject_st: 'State', extra: 'Other subject fields',
  issuer_cn: 'Issuer', ca_owner: 'CA owner', validation_type: 'Validation', cert_type: 'Type',
  key_type: 'Key', key_size: 'Key bits', sig_alg: 'Signature', is_ca: 'CA cert', domains: 'Reg-domains',
  serial: 'Serial', fingerprint: 'SHA-256', ct_log_url: 'CT log', ct_log_index: 'Log index',
};

const HIDDEN = ['san_count', 'subject_c', 'subject_st', 'extra', 'cert_type', 'key_type', 'key_size', 'sig_alg', 'is_ca',
  'domains', 'serial', 'fingerprint', 'ct_log_url', 'ct_log_index'];

// The common name is shown in the Names column, not on its own.
const OMIT = ['subject_cn'];

const DAY = 86400000;
const parseUTC = (s) => Date.parse(`${s.replace(' ', 'T')}Z`);

// daysLeft is whole days until expiry; an expired certificate always shows
// a negative number.
function daysLeft(s) {
  const d = (parseUTC(s) - Date.now()) / DAY;
  return d >= 0 ? Math.floor(d) : Math.min(-1, Math.ceil(d));
}

function nameList(s) {
  return s ? s.split(', ') : [];
}

const renderers = {
  // Dates show the day; the time is in the tooltip.
  not_before: (v, row, meta, td) => { td.classList.add('mono'); td.title = `${v} UTC`; return v.slice(0, 10); },
  not_after: (v, row, meta, td) => {
    const days = daysLeft(v);
    td.classList.add('mono');
    const n = Math.abs(days), unit = n === 1 ? 'day' : 'days';
    td.title = `${v} UTC (${days < 0 ? `expired ${n} ${unit} ago` : `${n} ${unit} left`})`;
    if (days < 0) td.classList.add('expired');
    return h('span', {}, v.slice(0, 10), h('span', { class: 'days' }, ` (${days})`));
  },
  // Names: the common name, or the first name if there is none, then how
  // many more; all of them in the tooltip and the details panel.
  sans: (v, row, meta, td) => {
    const names = nameList(v);
    const cn = row[meta.findIndex((m) => m.name === 'subject_cn')] || '';
    const first = cn || names[0] || '';
    const rest = names.filter((n) => n !== first).length;
    td.classList.add('mono');
    td.title = names.length ? names.slice(0, 100).join('\n') + (names.length > 100 ? `\n… ${names.length - 100} more` : '') : first;
    return rest ? h('span', {}, first, h('span', { class: 'more-n' }, `+${rest}`)) : first;
  },
  validation_type: (v) => h('span', { class: `badge ${v}` }, v),
  serial: (v, row, meta, td) => { td.classList.add('mono'); td.title = v; return v; },
  fingerprint: (v, row, meta, td) => { td.classList.add('mono'); return v; },
  ct_log_url: (v, row, meta, td) => { td.title = v; return v.replace(/^https?:\/\//, '').replace(/\/$/, ''); },
  extra: (v, row, meta, td) => { td.classList.add('mono'); td.title = v; return v; },
  is_ca: (v) => (v ? 'yes' : ''),
};

class RemoteSource {
  constructor(req, cfg) {
    this.req = req;
    this.cfg = cfg;
    this.defaultSort = 'not_before';
    this.exportHint = `Downloads every matching certificate, up to ${fmtN(cfg.export_rows)}, with the filter and sort applied. Excel holds at most 1,048,575 rows.`;
  }

  body(state, extra) {
    return { ...this.req, filter: state.filter, sort: state.sort, desc: state.desc, ...extra };
  }

  async load(state, signal) {
    const limit = this.cfg.page_rows;
    const r = await api('/api/search', this.body(state, { offset: state.offset, limit }), signal);
    return { meta: r.table.meta, rows: r.table.data, done: r.table.data.length < limit, elapsed: r.table.elapsed, subject: r.searched };
  }

  async count(state, signal) {
    const t = await api('/api/count', this.body(state), signal);
    return Number(t.data[0][0]);
  }

  dims() { return this.cfg.dims; }

  async summary(state, dim, signal) {
    const t = await api('/api/summary', this.body(state, { dim }), signal);
    return { items: t.data.map((r) => ({ value: r[0], count: Number(r[1]) })), groups: t.data.length ? Number(t.data[0][2]) : 0 };
  }

  pivot(state, r, c, signal) { return api('/api/pivot', this.body(state, { dim: r, coldim: c }), signal); }

  exportFields(state) { return { search: JSON.stringify(this.body(state)) }; }
}

(async function main() {
  const form = $('#search-form');
  const mode = $('#mode'), q = $('#q'), sub = $('#subdomains'), exp = $('#expired');
  const view = new ResultsView({ noun: 'certificates', storageKey: 'cw.cols.search.v2', defaultHidden: HIDDEN, omit: OMIT, renderers, labels: LABELS, cards: true });

  let cfg;
  try { cfg = await api('/api/config'); } catch (e) { view.root.hidden = false; view.setError(e); return; }

  const updateMode = () => {
    const [ph, hint] = HINTS[mode.value];
    q.placeholder = ph;
    $('#mode-hint').textContent = hint;
    const on = mode.value === 'domain';
    sub.disabled = !on;
    $('#opt-sub').classList.toggle('off', !on);
  };
  mode.addEventListener('change', updateMode);

  const fromURL = () => {
    const p = new URLSearchParams(location.search);
    mode.value = HINTS[p.get('mode')] ? p.get('mode') : 'domain';
    q.value = p.get('q') || '';
    sub.checked = p.get('sub') === '1';
    exp.checked = p.get('exp') === '1';
    updateMode();
    return q.value.trim() !== '';
  };

  const run = () => {
    const req = { mode: mode.value, q: q.value.trim(), subdomains: sub.checked && mode.value === 'domain', expired: exp.checked };
    if (!req.q) { q.focus(); return; }
    document.title = `${req.q} · certstream`;
    view.show(new RemoteSource(req, cfg));
  };

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const p = new URLSearchParams({ mode: mode.value, q: q.value.trim() });
    if (sub.checked && mode.value === 'domain') p.set('sub', '1');
    if (exp.checked) p.set('exp', '1');
    if (`?${p}` !== location.search) history.pushState(null, '', `/?${p}`);
    run();
  });
  // Only the Search button starts a search: not Enter, and not changing an
  // option.
  q.addEventListener('keydown', (e) => { if (e.key === 'Enter') e.preventDefault(); });
  window.addEventListener('popstate', () => { if (fromURL()) run(); });

  if (fromURL()) run();
})();
