// Certificate details: the database's row at once, then the full
// certificate, downloaded and parsed by the server. Shown in a side drawer
// from any results table, or on its own page (/cert?nb=...&serial=...).
'use strict';

const CERT_LABELS = {
  not_before: 'Issued', not_after: 'Expires', serial: 'Serial', fingerprint: 'SHA-256',
  ct_log_url: 'CT log', ct_log_index: 'Log index', issuer_cn: 'Issuer', ca_owner: 'CA owner',
  issuer_key_id: 'Issuer key ID', subject_cn: 'Common name', subject_o: 'Organisation',
  subject_c: 'Country', subject_st: 'State', other_subject_fields: 'Other subject fields',
  key_type: 'Key type', key_size: 'Key bits', sig_alg: 'Signature', san_count: 'Names',
  wildcard_sans: 'Wildcard names', cert_type: 'Type', validation_type: 'Validation', is_ca: 'CA certificate',
};

const searchHref = (mode, q, extra) => `/?${new URLSearchParams({ mode, q, ...extra })}`;

// certKeyFromRow finds the columns that identify a certificate: not_before
// and serial (hex). Rows without them cannot be opened.
function certKeyFromRow(meta, row) {
  const nb = meta.findIndex((m) => m.name === 'not_before');
  const sn = meta.findIndex((m) => m.name === 'serial' || m.name === 'serial_hex');
  if (nb < 0 || sn < 0 || row[nb] == null || row[sn] == null) return null;
  const serial = String(row[sn]);
  if (!/^[0-9a-fA-F:]+$/.test(serial)) return null;
  return { nb: String(row[nb]), serial };
}

const certQuery = (k) => new URLSearchParams({ nb: k.nb, serial: k.serial }).toString();

function kvList(fields) {
  const dl = h('dl', { class: 'kv' });
  for (const [label, node, cls] of fields) dl.append(h('dt', {}, label), h('dd', { class: cls || '' }, node));
  return dl;
}

// dbSection shows the row from the database, with links to related searches.
function dbSection(data) {
  const v = data.row.values;
  const fields = [];
  const names = v.san_identities || [];
  fields.push([`Names (${names.length})`, names.map((n) => h('span', {}, h('a', { href: searchHref('fqdn', n) }, n))), 'names']);
  const domains = v.reg_domains || [];
  if (domains.length) {
    fields.push(['Reg-domains', domains.flatMap((d, i) => [i ? ', ' : '', h('a', { href: searchHref('domain', d, { sub: 1 }) }, d)])]);
  }
  for (const m of data.row.meta) {
    if (['san_identities', 'reg_domains'].includes(m.name)) continue;
    const val = v[m.name];
    if (val === '' || val == null) continue;
    let node = cellText(val);
    if (m.name === 'subject_o') node = h('a', { href: searchHref('org', `"${val}"`) }, val);
    if (m.name === 'issuer_cn' || m.name === 'ca_owner') node = h('a', { href: searchHref('ca', val) }, val);
    fields.push([CERT_LABELS[m.name] || m.name, node]);
  }
  return kvList(fields);
}

function fieldNode(f) {
  if (f.values) {
    const list = h('div', { class: f.mono ? 'mono vals' : 'vals' });
    for (const x of f.values) list.append(h('span', {}, x));
    return list;
  }
  return h('span', { class: f.mono ? 'mono pre' : '' }, f.value || '');
}

// fullSection shows the parsed certificate.
function fullSection(raw) {
  const d = raw.details;
  const out = h('div', {});
  const from = raw.cached ? 'from the local cache' : `from ${raw.from}`;
  out.append(h('p', { class: raw.verified ? 'ok-note' : 'warn-note' }, raw.verified
    ? `Downloaded ${from}. Its SHA-256 matches the fingerprint in the database.`
    : `Downloaded ${from}, but its SHA-256 does not match the fingerprint in the database: this may be a different copy.`));
  for (const w of d.warnings || []) out.append(h('p', { class: 'warn-note' }, `Parsing warning: ${w}`));
  if (d.precert) out.append(h('p', { class: 'hint' }, 'This is a precertificate (it carries the CT poison extension).'));

  for (const s of d.sections) {
    out.append(h('h4', {}, s.title), kvList(s.fields.map((f) => [f.name, fieldNode(f)])));
  }
  out.append(h('h4', {}, `Extensions (${(d.extensions || []).length})`));
  for (const e of d.extensions || []) {
    out.append(h('div', { class: 'ext' },
      h('div', { class: 'ext-head' }, h('strong', {}, e.name), h('span', { class: 'mono hint' }, e.oid), e.critical ? h('span', { class: 'badge crit' }, 'critical') : null),
      kvList(e.fields.map((f) => [f.name, fieldNode(f)]))));
  }
  const copy = h('button', {
    type: 'button', class: 'tool',
    onclick: async () => {
      try { await navigator.clipboard.writeText(d.pem); copy.textContent = 'Copied'; } catch { copy.textContent = 'Copy failed'; }
    },
  }, 'Copy PEM');
  out.append(h('details', { class: 'pem' }, h('summary', {}, 'PEM'), h('pre', { class: 'sql-box' }, d.pem), copy));
  return out;
}

// renderCert fills container with a certificate's details.
async function renderCert(container, key, onTitle) {
  const q = certQuery(key);
  const head = h('div', { class: 'cert-head' }, h('h3', {}, 'Loading…'));
  const db = h('section', {}, h('p', { class: 'hint' }, 'Reading the database…'));
  const full = h('section', { class: 'full' });
  container.replaceChildren(head, db, full);

  let data;
  try {
    data = await api(`/api/cert?${q}`);
  } catch (e) {
    head.replaceChildren(h('h3', {}, 'Certificate'));
    db.replaceChildren(h('div', { class: 'error' }, e.message));
    return;
  }

  const v = data.row.values;
  const title = v.subject_cn || (v.san_identities || [])[0] || v.subject_o || `Serial ${v.serial}`;
  const expired = Date.parse(`${String(v.not_after).replace(' ', 'T')}Z`) < Date.now();
  if (onTitle) onTitle(title);
  head.replaceChildren(
    h('h3', {}, title),
    h('div', { class: 'badges' },
      h('span', { class: `badge ${v.validation_type}` }, v.validation_type),
      h('span', { class: `badge ${expired ? 'crit' : 'ok'}` }, expired ? 'expired' : 'valid'),
      v.is_ca ? h('span', { class: 'badge' }, 'CA') : null),
    h('div', { class: 'links' },
      h('a', { href: data.source.pem_url, download: '' }, 'Download PEM'),
      location.pathname === '/cert' ? null : h('a', { href: data.source.page_url, target: '_blank', rel: 'noopener' }, 'Open in new tab'),
      h('a', { href: data.source.view_url || data.source.crtsh_url, target: '_blank', rel: 'noopener noreferrer' }, 'crt.sh ↗')));
  db.replaceChildren(h('h4', {}, 'In the database'), dbSection(data));

  const where = data.source.kind === 'crt.sh' ? `crt.sh (ID ${v.ct_log_index})` : `${v.ct_log_url} (entry ${v.ct_log_index})`;
  full.replaceChildren(h('h4', {}, 'Full certificate'), h('p', { class: 'hint loading' }, `Downloading from ${where}…`));
  try {
    const raw = await api(`/api/cert/raw?${q}`);
    full.replaceChildren(h('h4', {}, 'Full certificate'), fullSection(raw));
  } catch (e) {
    full.replaceChildren(h('h4', {}, 'Full certificate'), h('div', { class: 'error' }, e.message),
      h('p', { class: 'hint' }, 'The details above come from the database.'));
  }
}

// openCert shows a certificate in a drawer over the page.
function openCert(key) {
  closeCert();
  const body = h('div', { class: 'drawer-body' });
  const close = h('button', { type: 'button', class: 'tool drawer-close', 'aria-label': 'Close', onclick: closeCert }, '✕');
  const drawer = h('aside', { class: 'drawer', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Certificate details', tabindex: '-1' }, close, body);
  const backdrop = h('div', { class: 'drawer-backdrop', onclick: closeCert });
  document.body.append(backdrop, drawer);
  document.body.classList.add('drawer-open');
  drawer.focus();
  renderCert(body, key);
}

function closeCert() {
  for (const el of document.querySelectorAll('.drawer, .drawer-backdrop')) el.remove();
  document.body.classList.remove('drawer-open');
}

document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeCert(); });

// The /cert page.
(function certPage() {
  const page = document.getElementById('cert-page');
  if (!page) return;
  const p = new URLSearchParams(location.search);
  if (!p.get('nb') || !p.get('serial')) {
    page.replaceChildren(h('p', { class: 'error' }, 'Open a certificate from a search, SQL or Ask results table.'));
    return;
  }
  renderCert(page, { nb: p.get('nb'), serial: p.get('serial') }, (t) => { document.title = `${t} · certstream`; });
})();
