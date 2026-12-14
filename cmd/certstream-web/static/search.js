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

const HIDDEN = ['subject_c', 'subject_st', 'extra', 'cert_type', 'key_type', 'key_size', 'sig_alg', 'is_ca',
  'domains', 'fingerprint', 'ct_log_url', 'ct_log_index'];

const isExpired = (s) => Date.parse(`${s.replace(' ', 'T')}Z`) < Date.now();

const searchLink = (mode, q, extra) => {
  const p = new URLSearchParams({ mode, q, ...extra });
  return `/?${p}`;
};

function nameList(s) {
  return s ? s.split(', ') : [];
}

const renderers = {
  not_before: (v, row, meta, td) => { td.classList.add('mono'); return v; },
  not_after: (v, row, meta, td) => {
    td.classList.add('mono');
    if (isExpired(v)) { td.classList.add('expired'); td.title = 'Expired'; }
    return v;
  },
  subject_cn: (v, row, meta, td) => { td.classList.add('mono'); td.title = v; return v; },
  sans: (v, row, meta, td) => {
    const names = nameList(v);
    td.classList.add('mono');
    td.title = names.length > 1 ? names.slice(0, 100).join('\n') + (names.length > 100 ? '\n…' : '') : v;
    const shown = names.slice(0, 2).join(', ');
    return names.length > 2 ? h('span', {}, shown, h('span', { class: 'more-n' }, `+${names.length - 2}`)) : shown;
  },
  validation_type: (v) => h('span', { class: `badge ${v}` }, v),
  serial: (v, row, meta, td) => { td.classList.add('mono'); td.title = v; return v; },
  fingerprint: (v, row, meta, td) => { td.classList.add('mono'); return v; },
  ct_log_url: (v, row, meta, td) => { td.title = v; return v.replace(/^https?:\/\//, '').replace(/\/$/, ''); },
  extra: (v, row, meta, td) => { td.classList.add('mono'); td.title = v; return v; },
  is_ca: (v) => (v ? 'yes' : ''),
};

function detail(row, meta) {
  const get = (n) => row[meta.findIndex((m) => m.name === n)];
  const dl = h('dl', { class: 'kv' });
  const add = (label, node, cls) => dl.append(h('dt', {}, label), h('dd', { class: cls || '' }, node));

  const names = nameList(get('sans'));
  add(`Names (${names.length})`, names.map((n) => h('span', {}, h('a', { href: searchLink('fqdn', n) }, n))), 'names');
  const domains = nameList(get('domains'));
  if (domains.length) {
    add('Reg-domains', domains.flatMap((d, i) => [i ? ', ' : '', h('a', { href: searchLink('domain', d, { sub: 1 }) }, d)]));
  }
  for (const m of meta) {
    if (['sans', 'domains'].includes(m.name)) continue;
    const v = get(m.name);
    if (v === '' || v == null) continue;
    let node = cellText(v);
    if (m.name === 'subject_o') node = h('a', { href: searchLink('org', `"${v}"`) }, v);
    if (m.name === 'issuer_cn' || m.name === 'ca_owner') node = h('a', { href: searchLink('ca', v) }, v);
    add(LABELS[m.name] || m.name, node);
  }

  const fp = get('fingerprint');
  const links = h('div', { class: 'links' },
    h('a', { href: `https://crt.sh/?sha256=${fp}`, target: '_blank', rel: 'noopener noreferrer' }, 'View on crt.sh ↗'));
  return h('div', {}, dl, links);
}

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
  const view = new ResultsView({ noun: 'certificates', storageKey: 'cw.cols.search', defaultHidden: HIDDEN, renderers, detail, labels: LABELS });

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
    if (HINTS[p.get('mode')]) mode.value = p.get('mode');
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
  for (const el of [sub, exp]) el.addEventListener('change', () => { if (q.value.trim()) form.requestSubmit(); });
  window.addEventListener('popstate', () => { if (fromURL()) run(); });

  if (fromURL()) run();
})();
