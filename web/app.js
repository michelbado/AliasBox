'use strict';
// AliasBox admin UI. All dynamic text goes through textContent (never innerHTML) to stay XSS-safe.
const $app = document.getElementById('app');
// replaceChildren() would render a conditional "cond && element" that is false as the text "false"; drop those.
const _replaceChildren = Element.prototype.replaceChildren;
Element.prototype.replaceChildren = function (...kids) { return _replaceChildren.apply(this, kids.flat().filter(k => k != null && k !== false)); };
let me = null, view = 'dashboard';

function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'on') for (const [ev, fn] of Object.entries(v)) e.addEventListener(ev, fn);
    else if (k === 'class') e.className = v;
    else if (v !== false && v != null) e.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat()) if (k != null && k !== false) e.append(k.nodeType ? k : document.createTextNode(String(k)));
  return e;
}
async function api(method, path, body) {
  const r = await fetch('/api/v1' + path, {
    method, credentials: 'same-origin',
    headers: { 'X-AliasBox': '1', ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  let data = {};
  try { data = await r.json(); } catch (_) {}
  if (r.status === 401 && data.error === 'authentication required' && path !== '/auth/login' && path !== '/me') { // other 401s (wrong password or code) are answers, not an expired session
    me = null; render(); throw new Error('session expired'); }
  if (!r.ok) throw new Error(data.error || ('HTTP ' + r.status));
  return data;
}
const can = p => me && me.permissions.includes(p);
const fmt = ms => ms ? new Date(ms).toLocaleString() : '-';
const fmtS = s => s ? new Date(s * 1000).toLocaleString() : '-';
function notice(box, text, ok) { box.replaceChildren(h('div', { class: 'msg ' + (ok ? 'ok' : 'err') }, text)); }
const guard = (box, fn) => async (...a) => { try { await fn(...a); } catch (e) { notice(box, e.message); } };

// ---------- shell ----------
const NAV = [['dashboard', 'Dashboard', 'stats:read'], ['clients', 'Clients', 'clients:read'], ['logs', 'Log search', 'logs:search'], ['bounces', 'Bounces', 'logs:search'],
  ['activity', 'Recent activity', 'activity:read'], ['queue', 'Queue', 'queue:read'], ['health', 'Health', 'health:read'], ['audit', 'Audit log', 'audit:read'], ['users', 'Users', 'users:manage'],
  ['sources', 'Sources', 'sources:manage'], ['alerts', 'Alerts', 'alerts:read'], ['trusted', 'Trusted logins', 'trusted:manage'], ['certs', 'Certificates', 'certs:manage'], ['keys', 'API keys', 'keys:manage'], ['account', 'Account', '']];

async function render() {
  if (!me) { try { const s = await api('GET', '/session'); me = s.authenticated ? s : null; } catch (_) { me = null; } }
  if (!me) return loginView();
  if (me.must_change) return passwordView(true);
  if (me.need_2fa) return twofaForced();
  const main = h('main');
  const nav = h('nav', {}, NAV.filter(n => !n[2] || can(n[2])).map(([k, label]) =>
    h('a', { class: k === view ? 'on' : '', on: { click: () => { view = k; render(); } } }, label)));
  $app.replaceChildren(h('header', {}, h('span', { class: 'brand' }, 'AliasBox'), nav,
    h('span', { class: 'mut' }, me.username + ' · ' + me.role),
    h('button', { class: 'sec', on: { click: async () => { try { await api('POST', '/auth/logout'); } catch (_) {} me = null; render(); } } }, 'Sign out')), main);
  const v = { dashboard, clients, logs: logSearch, bounces: bouncesView, activity: activityView, audit: () => auditView('audit'), queue, health: healthView, users, sources, alerts: alertsView, trusted: trustedView, certs: certsView, keys, account: async m => { passwordView(false, m); const c = h('div'); m.append(c); await twofaCard(c, null); } }[view];
  try { await v(main); } catch (e) { main.replaceChildren(h('div', { class: 'msg err' }, e.message)); }
}

function loginView() {
  const box = h('div');
  const u = h('input', { autocomplete: 'username', required: true }), p = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  const f = h('form', { class: 'card login', on: { submit: guard(box, async ev => {
    ev.preventDefault();
    const r = await api('POST', '/auth/login', { username: u.value, password: p.value });
    if (r.mfa_required) return codeStep(r.mfa_token);
    me = null; view = 'dashboard'; render();
  }) } }, h('h2', {}, 'AliasBox'), box, h('label', {}, 'Username', u), h('p'), h('label', {}, 'Password', p), h('p'), h('button', {}, 'Sign in'));
  $app.replaceChildren(f); u.focus();
}

// second step of the sign-in: the 6-digit code from the authenticator app, or a recovery code
function codeStep(token) {
  const box = h('div'), c = h('input', { autocomplete: 'one-time-code', inputmode: 'text', required: true });
  const f = h('form', { class: 'card login', on: { submit: guard(box, async ev => {
    ev.preventDefault();
    const r = await api('POST', '/auth/login/2fa', { mfa_token: token, code: c.value });
    me = null; view = 'dashboard'; await render();
    if (r.recovery_left !== undefined) notice(document.querySelector('main') || box, 'You signed in with a recovery code; ' + r.recovery_left + ' left. Create new ones under Account.', true);
  }) } }, h('h2', {}, 'Two-factor code'), box, h('p', { class: 'mut' }, 'Enter the 6-digit code from your authenticator app, or one of your recovery codes.'),
  h('label', {}, 'Code', c), h('p'), h('button', {}, 'Verify'), h('p'), h('button', { type: 'button', class: 'sec', on: { click: () => loginView() } }, 'Back'));
  $app.replaceChildren(f); c.focus();
}

// a role that must use two-factor sign-in has to set it up before anything else
async function twofaForced() {
  const box = h('div'), card = h('div', { class: 'card login' });
  $app.replaceChildren(h('header', {}, h('span', { class: 'brand' }, 'AliasBox'), h('span', { class: 'mut' }, me.username + ' · ' + me.role),
    h('button', { class: 'sec', on: { click: async () => { try { await api('POST', '/auth/logout'); } catch (_) {} me = null; render(); } } }, 'Sign out')),
    h('main', {}, h('div', { class: 'msg warn' }, 'Your role must use two-factor sign-in. Set it up now to continue.'), card));
  await twofaCard(card, () => { me = null; render(); });
}

// own two-factor settings: set up, recovery codes, turn off (not for roles that require it)
async function twofaCard(box, done) {
  const msg = h('div'), body = h('div');
  box.append(h('div', { class: 'card' }, h('h3', {}, 'Two-factor sign-in'), msg, body));
  const codesBox = codes => secretBox('Recovery codes (each works once, keep them somewhere safe)', codes.map((c, i) => [String(i + 1), c]));
  async function draw() {
    const st = await api('GET', '/me/2fa');
    if (st.enabled) {
      const pw = h('input', { type: 'password', autocomplete: 'current-password' }), code = h('input', { autocomplete: 'one-time-code' });
      body.replaceChildren(h('p', {}, h('span', { class: 'tag ok' }, 'on'), ' ' + st.recovery_left + ' recovery codes left'),
        h('div', { class: 'row' }, h('label', {}, 'Password', pw), h('label', {}, 'Current code', code),
          h('button', { class: 'sec', on: { click: guard(msg, async () => { const r = await api('POST', '/me/2fa/recovery-codes', { password: pw.value, code: code.value }); body.replaceChildren(codesBox(r.recovery_codes), h('button', { on: { click: () => draw() } }, 'Done')); }) } }, 'New recovery codes'),
          !st.required && h('button', { class: 'danger', on: { click: guard(msg, async () => { await api('POST', '/me/2fa/disable', { password: pw.value, code: code.value }); await draw(); }) } }, 'Turn off')),
        st.required && h('p', { class: 'mut' }, 'Your role must use two-factor sign-in, so it cannot be turned off. If you lose your device, a superadmin can reset it.'));
    } else {
      body.replaceChildren(h('p', {}, h('span', { class: 'tag warn' }, 'off'), ' Protect your sign-in with a code from an authenticator app.'),
        h('button', { on: { click: guard(msg, async () => {
          const s = await api('POST', '/me/2fa/setup');
          const code = h('input', { autocomplete: 'one-time-code', placeholder: '6-digit code' });
          body.replaceChildren(h('p', {}, '1. In your authenticator app (Google Authenticator, Microsoft Authenticator, Aegis, 1Password, …) add an account with "enter a setup key" and type this key:'),
            h('p', { class: 'mono secretkey' }, s.secret), h('p', { class: 'mut' }, 'Or open this link on the phone that has the app: ', h('a', { href: s.uri }, 'otpauth link')),
            h('p', {}, '2. Enter the 6-digit code the app shows now:'),
            h('div', { class: 'row' }, h('label', {}, 'Code', code), h('button', { on: { click: guard(msg, async () => {
              const r = await api('POST', '/me/2fa/enable', { code: code.value });
              body.replaceChildren(h('div', { class: 'msg ok' }, 'Two-factor sign-in is on.'), codesBox(r.recovery_codes),
                h('button', { on: { click: () => (done ? done() : draw()) } }, done ? 'I saved them: continue' : 'Done'));
            }) } }, 'Turn on')));
        }) } }, 'Set up two-factor sign-in'));
    }
  }
  await draw();
}

function passwordView(forced, main) {
  const box = h('div');
  const cur = h('input', { type: 'password', autocomplete: 'current-password' }), n1 = h('input', { type: 'password', autocomplete: 'new-password' }), n2 = h('input', { type: 'password', autocomplete: 'new-password' });
  const f = h('form', { class: 'card' + (forced ? ' login' : ''), on: { submit: guard(box, async ev => {
    ev.preventDefault();
    if (n1.value !== n2.value) throw new Error('new passwords do not match');
    await api('POST', '/me/password', { current: cur.value, new: n1.value });
    if (forced) { me = null; render(); } else { notice(box, 'Password changed', true); [cur, n1, n2].forEach(i => i.value = ''); }
  }) } }, h('h2', {}, forced ? 'Choose a new password' : 'Change password'), box,
  h('label', {}, 'Current password', cur), h('p'), h('label', {}, 'New password (min 12 characters)', n1), h('p'), h('label', {}, 'Repeat new password', n2), h('p'), h('button', {}, 'Change password'));
  if (forced) $app.replaceChildren(f); else main.replaceChildren(f);
}

// ---------- dashboard ----------
async function dashboard(main) {
  const s = await api('GET', '/stats');
  const lh = s.last_hour || {}, q = s.queue || {};
  const st = (n, l) => h('div', { class: 'stat' }, h('b', {}, (n ?? 0).toLocaleString()), h('span', {}, l));
  const queued = Object.values(q).reduce((x, y) => x + y, 0);
  main.replaceChildren(h('div', { class: 'stats' },
    st(queued, 'messages in the Postfix queue' + (s.queue_error ? ' (unavailable)' : '')), st(q.deferred, 'deferred (retrying)'),
    st(lh['mail.relayed'], 'delivered to relay, last hour'), st(lh['mail.deferred'], 'deferred, last hour'), st(lh['mail.failed'], 'failed, last hour'),
    st(lh['mail.discarded'], 'dropped (disabled), last hour'),
    st((lh['mail.rejected_unknown_alias'] || 0) + (lh['mail.rejected_relay_denied'] || 0) + (lh['mail.rejected_unauthorized'] || 0), 'rejected, last hour'),
    st(s.clients, 'clients (' + s.clients_disabled + ' disabled)'), st(s.aliases, 'masked addresses')),
    s.queue_error && h('p', { class: 'msg err' }, 'Queue: ' + s.queue_error));
}

// ---------- clients (built for millions: search + paging, never a full list) ----------
async function clients(main) {
  const box = h('div'), list = h('div', { class: 'card' }), body = h('tbody'), more = h('button', { class: 'sec' }, 'Load more'), info = h('p', { class: 'mut' });
  const q = h('input', { placeholder: 'Masked address, ref, name (start of), or a full real e-mail…' });
  const status = h('select', {}, [['', 'all'], ['active', 'active'], ['disabled', 'disabled']].map(([v, l]) => h('option', { value: v }, l)));
  let next = 0;
  async function load(reset) {
    if (reset) { body.replaceChildren(); next = 0; }
    const p = new URLSearchParams({ limit: 50 });
    if (q.value.trim()) p.set('q', q.value.trim());
    if (status.value) p.set('status', status.value);
    if (next) p.set('after_id', next);
    const d = await api('GET', '/clients?' + p);
    for (const c of d.items) body.append(h('tr', {},
      h('td', {}, c.ref), h('td', {}, c.name),
      h('td', { class: 'mono' }, c.aliases.map(a => h('div', {}, a.address + (a.disabled ? ' (off)' : ''))), c.alias_count > c.aliases.length && h('div', { class: 'mut' }, '+' + (c.alias_count - c.aliases.length) + ' more')),
      h('td', { class: 'mono' }, c.emails.map(e => h('div', {}, e))),
      h('td', {}, h('span', { class: 'tag ' + (c.disabled ? 'bad' : 'ok') }, c.disabled ? 'disabled' : 'active')),
      h('td', {}, h('button', { class: 'sec', on: { click: () => clientDialog(c.id, () => load(true)) } }, 'Open'))));
    next = d.next_after_id || 0; more.disabled = !d.has_more;
    info.textContent = (body.children.length ? body.children.length + ' shown' : 'No match') + ' · about ' + (d.approx_total_clients ?? 0).toLocaleString() + ' clients and ' + (d.approx_total_aliases ?? 0).toLocaleString() + ' masked addresses in total';
  }
  q.addEventListener('input', () => { clearTimeout(q._t); q._t = setTimeout(guard(box, () => load(true)), 300); });
  status.addEventListener('change', guard(box, () => load(true)));
  more.addEventListener('click', guard(box, () => load(false)));
  list.append(h('table', {}, h('thead', {}, h('tr', {}, ['Ref', 'Name', 'Masked addresses', 'Destinations (masked)', 'Status', ''].map(x => h('th', {}, x)))), body), h('p'), more, info);
  main.replaceChildren(box, h('div', { class: 'card' }, h('div', { class: 'row' }, h('label', {}, 'Search', q), h('label', {}, 'Status', status),
    can('clients:write') && h('button', { on: { click: () => clientDialog(0, () => load(true)) } }, 'New client')),
    h('p', { class: 'mut' }, 'Type at least 2 characters. Real destination addresses are encrypted, so search them by the complete address.')), list);
  await load(true);
}

function clientDialog(id, done) {
  const dlg = h('dialog'), box = h('div');
  document.body.append(dlg);
  dlg.addEventListener('close', () => { dlg.remove(); done && done(); });
  async function draw() {
    const c = id ? await api('GET', '/clients/' + id) : { ref: '', name: '', emails: [], aliases: [], disabled: false, emails_full: true };
    const w = can('clients:write');
    const ref = h('input', { value: c.ref, disabled: !w }), name = h('input', { value: c.name, disabled: !w });
    const emails = h('textarea', { disabled: !w || !c.emails_full, placeholder: 'one real address per line' }, c.emails.join('\n'));
    const al = h('input', { placeholder: 'e.g. 123 (or 123@clients.example.com); comma separated; blank = use ref' });
    const save = guard(box, async () => {
      const em = emails.value.split(/[\n,;]/).map(s => s.trim()).filter(Boolean);
      if (!id) { const r = await api('POST', '/clients', { ref: ref.value, name: name.value, emails: em, aliases: al.value.split(',').map(s => s.trim()).filter(Boolean) }); id = r.id; }
      else { const b = { ref: ref.value, name: name.value }; if (c.emails_full) b.emails = em; await api('PATCH', '/clients/' + id, b); }
      await draw(); notice(box, 'Saved', true);
    });
    const newAl = h('input', { placeholder: 'new masked address' });
    dlg.replaceChildren(h('h3', {}, id ? 'Client ' + c.ref : 'New client'), box,
      h('div', { class: 'row' }, h('label', {}, 'Ref (the id in your sending system)', ref), h('label', {}, 'Name', name)),
      h('label', {}, c.emails_full ? 'Destination addresses (all receive each mail)' : 'Destinations (masked for your role)', emails),
      !id && h('p', {}, h('label', {}, 'Masked address(es)', al)),
      id && h('h3', {}, 'Masked addresses (' + c.alias_count + ')'),
      id && h('table', {}, h('tbody', {}, c.aliases.map(a => h('tr', {}, h('td', { class: 'mono' }, a.address),
        h('td', {}, h('span', { class: 'tag ' + (a.disabled ? 'bad' : 'ok') }, a.disabled ? 'disabled' : 'active')),
        w && h('td', { class: 'acts' },
          h('button', { class: 'sec', on: { click: guard(box, async () => { await api('PATCH', '/aliases/' + a.id, { disabled: !a.disabled }); await draw(); }) } }, a.disabled ? 'Enable' : 'Disable'),
          h('button', { class: 'danger', on: { click: guard(box, async () => { if (confirm('Delete ' + a.address + '?')) { await api('DELETE', '/aliases/' + a.id); await draw(); } }) } }, 'Delete')))))),
      id && c.alias_count > c.aliases.length && h('p', { class: 'mut' }, 'Showing the first ' + c.aliases.length + '. Search the address on the Clients page to open the client that owns it, or use GET /api/v1/clients/' + id + '/aliases to page through all.'),
      id && w && h('div', { class: 'row' }, h('label', {}, 'Add masked address', newAl),
        h('button', { class: 'sec', on: { click: guard(box, async () => { await api('POST', '/clients/' + id + '/aliases', { address: newAl.value }); await draw(); }) } }, 'Add')),
      h('p'), h('div', { class: 'acts' },
        w && h('button', { on: { click: save } }, id ? 'Save' : 'Create'),
        id && w && h('button', { class: c.disabled ? '' : 'danger', on: { click: guard(box, async () => { await api('PATCH', '/clients/' + id, { disabled: !c.disabled }); await draw(); }) } }, c.disabled ? 'Enable client' : 'Disable client (ignore all mail)'),
        id && w && h('button', { class: 'danger', on: { click: guard(box, async () => { if (confirm('Delete client and erase destination addresses?')) { await api('DELETE', '/clients/' + id); dlg.close(); } }) } }, 'Delete'),
        h('button', { class: 'sec', on: { click: () => dlg.close() } }, 'Close')));
  }
  dlg.showModal(); draw().catch(e => notice(box, e.message));
}

// ---------- recent activity (AliasBox policy decisions) ----------
const ACTIONS = ['', 'mail.rcpt_accepted', 'mail.received', 'mail.ignored_disabled', 'mail.ignored_no_target',
  'mail.rejected_unknown_alias', 'mail.rejected_relay_denied', 'mail.rejected_unauthorized'];

async function activityView(main) {
  const box = h('div'), body = h('tbody');
  const f = { ip: h('input'), alias: h('input'), q: h('input', { placeholder: 'sender, client ref, source, queue id' }), action: h('select', {}, ACTIONS.map(a => h('option', { value: a }, a || 'any decision'))) };
  async function load() {
    const p = new URLSearchParams({ limit: 300 });
    for (const [k, el] of Object.entries(f)) if (el.value) p.set(k, el.value);
    const d = await api('GET', '/activity?' + p);
    body.replaceChildren(...d.items.map(i => h('tr', {}, h('td', {}, new Date(i.ts).toLocaleString()), h('td', { class: 'mono' }, i.ip), h('td', {}, i.source), h('td', {}, i.action),
      h('td', { class: 'mono' }, i.alias), h('td', {}, i.client), h('td', { class: 'mono' }, i.sender), h('td', { class: 'mono' }, i.queue_id), h('td', {}, i.reason))));
  }
  const lab = (t, el) => h('label', {}, t, el);
  main.replaceChildren(box, h('div', { class: 'card' }, h('h2', {}, 'Recent activity'),
    h('p', { class: 'mut' }, 'The newest decisions made when mail arrives (who sent to which masked address, rejected or dropped). For the whole delivery story of an address or IP over a date range use Log search.'),
    h('div', { class: 'row' }, lab('Source IP', f.ip), lab('Masked address', f.alias), lab('Decision', f.action), lab('Contains', f.q), h('button', { on: { click: guard(box, load) } }, 'Refresh'))),
    h('div', { class: 'card' }, h('table', {}, h('thead', {}, h('tr', {}, ['Time', 'IP', 'Source', 'Decision', 'Masked address', 'Client', 'Sender', 'Queue id', 'Reason'].map(x => h('th', {}, x)))), body)));
  await load();
}

// ---------- bounces: recipients the relay refused for good, per client ----------
async function bouncesView(main) {
  const box = h('div'), out = h('div');
  const client = h('input', { placeholder: 'client ref (optional)' }), alias = h('input', { placeholder: '123@clients.example.com (optional)' });
  const days = h('select', {}, [[1, 'last 24 hours'], [3, 'last 3 days'], [7, 'last 7 days'], [30, 'last 30 days']].map(([v, t]) => h('option', { value: v }, t)));
  async function run() {
    out.replaceChildren(h('p', { class: 'mut' }, 'Reading the Postfix log…'));
    const p = new URLSearchParams({ days: days.value });
    if (client.value.trim()) p.set('client', client.value.trim());
    if (alias.value.trim()) p.set('alias', alias.value.trim());
    const d = await api('GET', '/bounces?' + p);
    const kids = [h('p', { class: 'mut' }, d.total + ' refused recipient(s) · ' + d.files_searched + ' log file(s)' + (d.index_skipped ? ' (' + d.index_skipped + ' skipped by the index)' : '') + ' · ' + (d.took_ms / 1000).toFixed(1) + ' s')];
    if (d.truncated) kids.push(h('div', { class: 'msg err' }, 'Result is partial (too many hits or time limit): narrow the period or filter by client.'));
    if (d.total) {
      const top = (title, list) => h('div', {}, h('b', {}, title), ...list.map(x => h('div', { class: 'mono' }, x.key + '  ×' + x.count)));
      kids.push(h('div', { class: 'card row' }, top('Clients with most refusals', d.by_client), top('Status codes', d.by_dsn)));
      kids.push(h('div', { class: 'card' }, h('table', {}, h('thead', {}, h('tr', {}, ['Time', 'Client', 'Masked address', 'Real destination', 'Code', 'Relay answer', 'Queue id'].map(x => h('th', {}, x)))),
        h('tbody', {}, d.items.map(i => h('tr', {}, h('td', {}, new Date(i.ts).toLocaleString()), h('td', {}, i.client || (i.kind === 'expired' ? '(see queue id)' : '-')), h('td', { class: 'mono' }, i.alias),
          h('td', { class: 'mono' }, i.to), h('td', { class: 'mono' }, i.dsn), h('td', {}, i.reason), h('td', { class: 'mono' }, i.queue_id)))))));
    } else kids.push(h('p', {}, 'No refused recipients in this period.'));
    out.replaceChildren(...kids);
  }
  const lab = (t, el) => h('label', {}, t, el);
  main.replaceChildren(box, h('div', { class: 'card' }, h('h2', {}, 'Bounces'),
    h('p', { class: 'mut' }, 'Recipients the relay refused for good (no such mailbox, blocked, quota, unverified sender). The sending system is never told: failure notices go to the envelope address only (setting ALIASBOX_BOUNCE_DELIVERY). A message that stayed in the queue until it expired is listed with its queue id: look it up in Log search.'),
    h('div', { class: 'row' }, lab('Period', days), lab('Client', client), lab('Masked address', alias), h('button', { on: { click: guard(box, run) } }, 'Show'))), out);
  await run();
}

// ---------- log search (ripgrep over the Postfix + AliasBox logs) ----------
async function logSearch(main) {
  const box = h('div'), out = h('div');
  const day = d => d.toISOString().slice(0, 10);
  const q = h('input', { placeholder: 'jane.doe@gmail.com, 123@clients.example.com, 203.0.113.5, sender, queue id…' });
  const from = h('input', { type: 'date', value: day(new Date(Date.now() - 7 * 864e5)) }), to = h('input', { type: 'date', value: day(new Date()) });
  const quick = (label, days) => h('button', { class: 'sec', on: { click: () => { from.value = day(new Date(Date.now() - days * 864e5)); to.value = day(new Date()); } } }, label);
  async function run() {
    out.replaceChildren(h('p', { class: 'mut' }, 'Searching…'));
    const d = await api('GET', '/logs/search?' + new URLSearchParams({ q: q.value.trim(), from: from.value, to: to.value }));
    const kids = [h('p', { class: 'mut' }, d.transactions.length + ' message(s), ' + d.events.length + ' other event(s) · ' + d.files_searched + ' log file(s) · ' + (d.took_ms / 1000).toFixed(1) + ' s')];
    if (d.truncated) kids.push(h('div', { class: 'msg err' }, 'Result is partial (too many hits or time limit). Searched back to ' + d.searched_back_to + '. Narrow the date range or be more specific.'));
    for (const t of d.transactions) kids.push(h('div', { class: 'card' },
      h('div', { class: 'row' }, h('div', {}, h('b', {}, new Date(t.ts).toLocaleString()), ' · ', h('span', { class: 'mono' }, t.queue_id)),
        h('div', { class: 'mut' }, 'client IP ', h('span', { class: 'mono' }, t.client_ip || '-'), ' · sender ', h('span', { class: 'mono' }, t.sender || t.from || '-'))),
      h('table', {}, h('thead', {}, h('tr', {}, ['Masked address', 'Delivered to', 'Status', 'Relay answer'].map(x => h('th', {}, x)))),
        h('tbody', {}, t.to.map(x => h('tr', {}, h('td', { class: 'mono' }, x.orig_to), h('td', { class: 'mono' }, x.addr),
          h('td', {}, h('span', { class: 'tag ' + (x.status === 'sent' ? 'ok' : x.status === 'deferred' ? 'warn' : 'bad') }, x.status)), h('td', { class: 'mono' }, x.response))))),
      h('details', {}, h('summary', { class: 'mut' }, t.lines.length + ' log line(s)'), h('pre', { class: 'mono' }, t.lines.map(l => l.text).join('\n')))));
    if (d.events.length) kids.push(h('div', { class: 'card' }, h('h3', {}, 'Events without a queued message (rejections, connects)'), h('pre', { class: 'mono' }, d.events.map(l => l.text).join('\n'))));
    out.replaceChildren(...kids);
  }
  const go = guard(box, run);
  q.addEventListener('keydown', ev => { if (ev.key === 'Enter') go(); });
  main.replaceChildren(box, h('div', { class: 'card' }, h('h2', {}, 'Log search'),
    h('p', { class: 'mut' }, 'Finds every trace of an address, IP or sender in the Postfix and AliasBox logs for the chosen days (UTC dates), then shows the full story of each message. Searches are recorded in the audit log.'),
    !can('clients:reveal') && h('p', { class: 'mut' }, 'Your role can search by a complete e-mail address, an IP address or a queue id (no partial text); addresses in the results are masked.'),
    h('div', { class: 'row' }, h('label', {}, 'Search for', q), h('label', {}, 'From', from), h('label', {}, 'To', to), h('button', { on: { click: go } }, 'Search')),
    h('div', { class: 'acts' }, quick('Today', 0), quick('7 days', 7), quick('30 days', 30), quick('60 days', 60))), out);
}

// ---------- administrative audit log ----------
async function auditView(kind) {
  const box = h('div'), body = h('tbody'), more = h('button', { class: 'sec' }, 'Load more');
  const f = { actor: h('input'), action: h('input', { placeholder: 'e.g. client.disable' }), object: h('input'), q: h('input') };
  let next = 0;
  async function load(reset) {
    if (reset) { body.replaceChildren(); next = 0; }
    const p = new URLSearchParams({ limit: 100 });
    for (const [k, el] of Object.entries(f)) if (el.value) p.set(k, el.value);
    if (next) p.set('before_id', next);
    const d = await api('GET', '/audit?' + p);
    for (const i of d.items) body.append(h('tr', {}, h('td', {}, new Date(i.ts).toLocaleString()), h('td', { class: 'mono' }, i.ip), h('td', {}, i.actor),
      h('td', {}, i.action), h('td', { class: 'mono' }, i.object), h('td', { class: 'mono' }, JSON.stringify(i.detail))));
    next = d.next_before_id; more.disabled = d.items.length < 100;
  }
  more.addEventListener('click', guard(box, () => load(false)));
  const lab = (t, el) => h('label', {}, t, el);
  const verify = can('audit:verify') && h('button', { class: 'sec', on: { click: guard(box, async () => {
    const r = await api('GET', '/audit/verify'); notice(box, r.message + ' (' + r.rows + ' rows)', r.ok); }) } }, 'Verify integrity');
  const sendAnchor = can('audit:hold') && h('button', { class: 'sec', on: { click: guard(box, async () => {
    const r = await api('POST', '/audit/anchor/send'); notice(box, 'The newest anchor was sent to ' + r.recipients + ' recipient(s). Check that it arrived.', true); await drawPolicy();
  }) } }, 'Send anchor copy now');
  const checkAnchor = can('audit:verify') && h('button', { class: 'sec', on: { click: guard(box, async () => {
    const id = prompt('Anchor copy you kept (from the daily message): entry number'); if (!id) return;
    const hash = prompt('...and its hash (64 characters)'); if (!hash) return;
    const r = await api('GET', '/audit/anchor-check?id=' + encodeURIComponent(id.replace('#', '').trim()) + '&hash=' + encodeURIComponent(hash.trim()));
    notice(box, r.detail, r.match);
  }) } }, 'Check an anchor copy');
  // mail logs are sealed hourly in this audit log; this re-hashes the files and compares
  const verifyLogs = can('audit:verify') && h('button', { class: 'sec', on: { click: guard(box, async () => {
    const d = prompt('Check log files sealed in the last how many days? (0 = all, can take long)', '7'); if (d === null) return;
    notice(box, 'Checking the log files…', true);
    const r = await api('GET', '/logs/verify?days=' + encodeURIComponent(d));
    notice(box, r.message + (r.expired ? ' · ' + r.expired + ' removed by retention (normal)' : '') + (r.unsealed ? ' · ' + r.unsealed + ' closed files not sealed yet' : ''), r.ok);
    if (!r.ok) box.append(h('table', {}, h('tbody', {}, r.problems.map(p => h('tr', {}, h('td', {}, h('span', { class: 'tag bad' }, p.status)), h('td', { class: 'mono' }, p.name), h('td', { class: 'mut' }, p.detail))))));
  }) } }, 'Verify mail logs');
  // retention: what is archived, and the legal hold (only the audit log of the admin actions; the mail logs have their own retention)
  const policy = h('div', { class: 'mut' });
  async function drawPolicy() {
    if (kind !== 'audit') return;
    const st = await api('GET', '/audit/status');
    const hold = st.legal_hold || {};
    const off = st.offserver || {};
    policy.replaceChildren(h('p', {}, st.retain_days ? 'Entries older than ' + st.retain_days + ' days are archived to files (the chain stays verifiable).' : 'Nothing is ever deleted from this log (no retention set).',
      st.archived_rows ? ' ' + st.archived_rows.toLocaleString() + ' entries archived, up to ' + fmt(st.archived_until) + '.' : ''),
      h('p', {}, 'Hash chain: keyed (HMAC) since entry #' + st.keyed_from + '. Anchored in a local file' + (st.last_anchor_at ? ' (last ' + fmtS(st.last_anchor_at) + ')' : ' (first anchor soon)') + '.',
        off.every_hours ? (off.recipients ? ' Off-server copy: sent every ' + off.every_hours + ' h to ' + off.recipients + ' recipient(s)' + (off.last_sent ? ' (last ' + fmtS(off.last_sent) + ')' : '') + '.' : '') : ' Off-server copy is switched off.'),
      off.every_hours && !off.recipients ? h('div', { class: 'msg warn' }, 'Nobody receives the daily off-server copy yet. A rewritten or shortened audit log can only be proven against a copy kept outside this server: on the Alerts page add a recipient (an e-mail address or a webhook) and tick "Daily audit-log anchor".') : null,
      hold.on ? h('div', { class: 'msg warn' }, 'LEGAL HOLD is on: nothing is archived or deleted. Reason: ' + hold.reason + (hold.by ? ' (set by ' + hold.by + ')' : '') + (hold.source === 'environment' ? ' [set in the server environment]' : '')) : null,
      st.can_hold && hold.source !== 'environment' ? h('button', { class: 'sec', on: { click: guard(box, async () => {
        if (hold.on) { if (!confirm('Lift the legal hold? Archiving resumes at its next run.')) return; await api('PUT', '/audit/hold', { on: false }); }
        else { const r = prompt('Legal hold: nothing will be archived or deleted until you lift it. Reason (kept in the audit log):'); if (!r) return; await api('PUT', '/audit/hold', { on: true, reason: r }); }
        await drawPolicy(); await load(true);
      }) } }, hold.on ? 'Lift legal hold' : 'Set legal hold') : null);
  }
  const main = $app.querySelector('main');
  main.replaceChildren(box, h('div', { class: 'card' }, h('h2', {}, 'Administrative audit log'), policy,
    h('div', { class: 'row' }, lab('Actor', f.actor), lab('Action', f.action), lab('Object', f.object), lab('Contains', f.q), h('button', { on: { click: guard(box, () => load(true)) } }, 'Search'), verify, checkAnchor, sendAnchor, verifyLogs)),
    h('div', { class: 'card' }, h('table', {}, h('thead', {}, h('tr', {}, ['Time', 'IP', 'Actor', 'Action', 'Object', 'Detail'].map(x => h('th', {}, x)))), body), h('p'), more));
  await drawPolicy();
  await load(true);
}

// ---------- health ----------
const HEALTH_NAMES = { api: 'AliasBox API', database: 'Database', socketmap: 'Alias lookup (Postfix socketmap)', policy: 'Sender policy (Postfix policy)', postfix_smtp: 'Postfix SMTP port', postfix_smtps: 'Postfix SMTP port (SSL on connect)',
  postfix_queue: 'Postfix queue', web_tls: 'Web UI / API encryption', web_cert: 'Certificate: web UI / API', smtp_cert: 'Certificate: inbound SMTP', relay: 'Relay delivery (last hour)', disk_data: 'Disk free: data directory', disk_log: 'Disk free: log directory', logs: 'Logs', log_seal: 'Log tamper evidence', log_index: 'Log search index', process: 'AliasBox process' };
async function healthView(main) {
  const box = h('div'), body = h('tbody'), head = h('p'), when = h('p', { class: 'mut' });
  const tag = s => h('span', { class: 'tag ' + (s === 'ok' ? 'ok' : s === 'warn' ? 'warn' : 'bad') }, s === 'ok' ? 'OK' : s === 'warn' ? 'WARNING' : 'CRITICAL');
  async function load() {
    const d = await api('GET', '/health');
    head.replaceChildren(tag(d.status), ' ', d.status === 'ok' ? 'All components are healthy.' : d.status === 'warn' ? 'Something needs attention.' : 'A component is down or critical.');
    when.textContent = 'Checked ' + fmtS(d.checked_at) + ' · version ' + d.version + ' · up ' + Math.floor(d.uptime_seconds / 60).toLocaleString() + ' min · refreshes every 15 s';
    body.replaceChildren(d.components.map(c => h('tr', {}, h('td', {}, HEALTH_NAMES[c.name] || c.name), h('td', {}, tag(c.status)), h('td', {}, c.detail))));
  }
  const again = guard(box, load);
  main.replaceChildren(box, h('div', { class: 'card' }, h('div', { class: 'row' }, h('h3', {}, 'System health'), h('button', { class: 'sec', on: { click: again } }, 'Check now')), head, when,
    h('table', {}, h('thead', {}, h('tr', {}, ['Component', 'Status', 'Detail'].map(x => h('th', {}, x)))), body)));
  await load();
  (function tick() { setTimeout(() => { if (document.body.contains(body)) { again(); tick(); } }, 15000); })();
}

// ---------- queue (Postfix) ----------
async function queue(main) {
  const box = h('div'), card = h('div', { class: 'card' }), counts = h('p', { class: 'mut' });
  const st = h('select', {}, [['', 'all queues'], ['deferred', 'deferred'], ['active', 'active'], ['incoming', 'incoming'], ['hold', 'hold']].map(([v, l]) => h('option', { value: v }, l)));
  const q = h('input', { placeholder: 'recipient, sender or queue id' });
  async function load() {
    const d = await api('GET', '/queue?' + new URLSearchParams({ queue: st.value, q: q.value.trim(), limit: 100 }));
    counts.textContent = Object.entries(d.counts || {}).map(([k, v]) => k + ': ' + v.toLocaleString()).join(' · ') || 'Queue is empty';
    card.replaceChildren(h('table', {}, h('thead', {}, h('tr', {}, ['Queue id', 'Queue', 'Arrived', 'Recipients', 'Waiting because', ''].map(x => h('th', {}, x)))),
      h('tbody', {}, d.items.map(i => h('tr', {}, h('td', { class: 'mono' }, i.queue_id), h('td', {}, i.queue), h('td', {}, fmtS(i.arrival)),
        h('td', { class: 'mono' }, i.recipients.map(r => h('div', {}, r.address))), h('td', {}, i.recipients.map(r => h('div', {}, r.reason || '-'))),
        h('td', { class: 'acts' }, can('queue:write') && h('button', { class: 'sec', on: { click: guard(box, async () => { await api('POST', '/queue/' + i.queue_id + '/retry'); await load(); }) } }, 'Retry now'),
          can('queue:write') && h('button', { class: 'danger', on: { click: guard(box, async () => { if (confirm('Delete queued message ' + i.queue_id + '?')) { await api('POST', '/queue/' + i.queue_id + '/cancel'); await load(); } }) } }, 'Delete')))))));
  }
  st.addEventListener('change', guard(box, load)); q.addEventListener('keydown', ev => { if (ev.key === 'Enter') guard(box, load)(); });
  main.replaceChildren(box, h('div', { class: 'card' }, h('div', { class: 'row' }, h('label', {}, 'Queue', st), h('label', {}, 'Filter', q), h('button', { on: { click: guard(box, load) } }, 'Refresh')), counts), card); await load();
}

// ---------- admin lists ----------
function secretBox(title, pairs) {
  return h('div', { class: 'secret' }, h('b', {}, title + ' — shown only once, copy it now'), pairs.map(([k, v]) => h('div', { class: 'mono' }, k + ': ' + v)));
}

async function users(main) {
  const box = h('div'), card = h('div', { class: 'card' });
  const u = h('input'), pw = h('input', { type: 'password', autocomplete: 'new-password' }), role = h('select', {}, ['admin', 'auditor', 'superadmin'].map(r => h('option', {}, r)));
  async function load() {
    const d = await api('GET', '/users');
    card.replaceChildren(h('table', {}, h('thead', {}, h('tr', {}, ['User', 'Role', 'Alert e-mail', '2FA', 'Last login', 'Status', ''].map(x => h('th', {}, x)))), h('tbody', {}, d.items.map(x => h('tr', {},
      h('td', {}, x.username), h('td', {}, h('select', { on: { change: guard(box, async ev => { await api('PATCH', '/users/' + x.id, { role: ev.target.value }); await load(); }) } },
        ['admin', 'auditor', 'superadmin'].map(r => h('option', { selected: r === x.role }, r)))),
      h('td', {}, x.email || h('span', { class: 'mut' }, '-'), ' ', h('button', { class: 'sec', on: { click: guard(box, async () => { const v = prompt('E-mail address for alerts to ' + x.username + ' (empty removes it)', x.email || ''); if (v !== null) { await api('PATCH', '/users/' + x.id, { email: v }); await load(); } }) } }, 'Set')),
      h('td', {}, h('span', { class: 'tag ' + (x.totp ? 'ok' : 'mut') }, x.totp ? 'on' : 'off'), x.totp && [' ', h('button', { class: 'sec', on: { click: guard(box, async () => { if (confirm('Remove two-factor sign-in for ' + x.username + '? Their sessions end.')) { await api('POST', '/users/' + x.id + '/2fa/reset'); notice(box, 'Two-factor removed for ' + x.username, true); await load(); } }) } }, 'Reset')]),
      h('td', {}, fmtS(x.last_login)),
      h('td', {}, h('span', { class: 'tag ' + (x.disabled ? 'bad' : 'ok') }, x.disabled ? 'disabled' : 'active')),
      h('td', { class: 'acts' }, h('button', { class: 'sec', on: { click: guard(box, async () => { await api('PATCH', '/users/' + x.id, { disabled: !x.disabled }); await load(); }) } }, x.disabled ? 'Enable' : 'Disable'),
        h('button', { class: 'sec', on: { click: guard(box, async () => { const p = prompt('Temporary password for ' + x.username + ' (min 12 chars)'); if (p) { await api('PATCH', '/users/' + x.id, { password: p }); notice(box, 'Password reset; user must change it at next login', true); } }) } }, 'Reset password'),
        h('button', { class: 'danger', on: { click: guard(box, async () => { if (confirm('Delete ' + x.username + '?')) { await api('DELETE', '/users/' + x.id); await load(); } }) } }, 'Delete')))))));
  }
  main.replaceChildren(box, h('div', { class: 'card' }, h('h3', {}, 'New user'), h('div', { class: 'row' }, h('label', {}, 'Username', u), h('label', {}, 'Temporary password', pw), h('label', {}, 'Role', role),
    h('button', { on: { click: guard(box, async () => { await api('POST', '/users', { username: u.value, password: pw.value, role: role.value }); u.value = pw.value = ''; notice(box, 'User created', true); await load(); }) } }, 'Create'))), card);
  await load();
}

async function sources(main) {
  const box = h('div'), card = h('div', { class: 'card' });
  const n = h('input'), c = h('input', { placeholder: '203.0.113.5, 10.0.0.0/24' });
  async function showLogin(id) {
    const r = await api('POST', '/sources/' + id + '/login');
    box.replaceChildren(secretBox('SMTP login', [['user name', r.user], ['password', r.password]]), h('p', { class: 'mut' }, 'Give these to the sending system: SMTP server = this host, port 25 (or the SSL port), STARTTLS first, then AUTH PLAIN or LOGIN. The login works from any address. The password cannot be shown again.'));
    await load();
  }
  async function load() {
    const d = await api('GET', '/sources');
    card.replaceChildren(h('table', {}, h('thead', {}, h('tr', {}, (d.smtp_auth ? ['Name', 'Allowed IPs', 'SMTP login', 'Abuse limits', 'Status', ''] : ['Name', 'Allowed IPs', 'Abuse limits', 'Status', '']).map(x => h('th', {}, x)))), h('tbody', {}, d.items.map(x => h('tr', {},
      h('td', {}, x.name), h('td', { class: 'mono' }, x.cidrs),
      d.smtp_auth && h('td', {}, x.has_login ? [h('span', { class: 'mono' }, x.smtp_user), ' ', h('button', { class: 'sec', on: { click: guard(box, async () => { if (confirm('Create a new password for ' + x.name + '? The old one stops working at once.')) await showLogin(x.id); }) } }, 'New password'), ' ', h('button', { class: 'danger', on: { click: guard(box, async () => { if (confirm('Remove the login of ' + x.name + '? It can then send only from its allowed IPs.')) { await api('DELETE', '/sources/' + x.id + '/login'); await load(); } }) } }, 'Remove')] : h('button', { class: 'sec', on: { click: guard(box, () => showLogin(x.id)) } }, 'Create login')),
      h('td', {}, x.limit_mode === 'none' ? h('span', { class: 'tag ok' }, 'never limited') : [h('span', { class: 'tag ' + (x.limit_mode === 'enforce' ? 'warn' : 'mut') }, x.limit_mode === 'enforce' ? 'enforced' : 'alert only'), ' ' + (x.limit_per_minute ? x.limit_per_minute + '/min ' : '') + (x.limit_per_hour ? x.limit_per_hour + '/hour' : ''), h('div', { class: 'mut' }, 'now: ' + x.recipients_last_minute + '/min, ' + x.recipients_last_hour + '/hour')]),
      h('td', {}, h('span', { class: 'tag ' + (x.disabled ? 'bad' : 'ok') }, x.disabled ? 'disabled' : 'active')),
      h('td', { class: 'acts' },
        h('button', { class: 'sec', on: { click: guard(box, async () => { const v = prompt('Allowed IPs/CIDRs (comma separated)', x.cidrs); if (v !== null) { await api('PATCH', '/sources/' + x.id, { cidrs: v }); await load(); } }) } }, 'Edit IPs'),
        h('button', { class: 'sec', on: { click: guard(box, async () => {
          const m = prompt('Abuse limits for ' + x.name + '.\nnone = never limited, never even counted (safest for trusted sending systems)\nalert = only alert when over the limit, mail is never held back\nenforce = over the limit the sender is told to retry later (temporary, nothing is lost)', x.limit_mode);
          if (m === null) return;
          const body = { limit_mode: m.trim() };
          if (body.limit_mode !== 'none') { const a = prompt('Recipients per minute (0 = no limit)', x.limit_per_minute); if (a === null) return; const b = prompt('Recipients per hour (0 = no limit)', x.limit_per_hour); if (b === null) return; body.limit_per_minute = parseInt(a, 10) || 0; body.limit_per_hour = parseInt(b, 10) || 0; }
          await api('PATCH', '/sources/' + x.id, body); await load(); }) } }, 'Limits'),
        h('button', { class: 'sec', on: { click: guard(box, async () => { await api('PATCH', '/sources/' + x.id, { disabled: !x.disabled }); await load(); }) } }, x.disabled ? 'Enable' : 'Disable'),
        h('button', { class: 'danger', on: { click: guard(box, async () => { if (confirm('Delete source ' + x.name + '?')) { await api('DELETE', '/sources/' + x.id); await load(); } }) } }, 'Delete')))))));
  }
  main.replaceChildren(box, h('div', { class: 'card' }, h('h3', {}, 'Allowed senders (sending systems that may submit mail to AliasBox, by IP address)'),
    h('div', { class: 'row' }, h('label', {}, 'Name', n), h('label', {}, 'Allowed IPs / CIDRs', c),
      h('button', { on: { click: guard(box, async () => { await api('POST', '/sources', { name: n.value, cidrs: c.value }); notice(box, 'Source added', true); n.value = c.value = ''; await load(); }) } }, 'Add'))), card);
  await load();
}

// ---------- alerts: what is watched, who receives which kind ----------
async function alertsView(main) {
  const box = h('div'), top = h('div', { class: 'card' }), rc = h('div', { class: 'card' }), hist = h('div', { class: 'card' });
  const lvl = l => h('span', { class: 'tag ' + (l === 'crit' ? 'bad' : l === 'warn' ? 'warn' : 'ok') }, l);
  let S = null, R = null;
  const kindBoxes = (sel, onchange) => S.kinds.map(k => h('label', { class: 'chk', title: k.description }, h('input', { type: 'checkbox', checked: sel.includes(k.id), on: { change: ev => onchange(k.id, ev.target.checked) } }), ' ' + k.title));

  async function load() {
    S = await api('GET', '/alerts/settings');
    R = await api('GET', '/alerts/recipients');
    drawTop(); drawRcpt(); await drawHist();
  }
  function drawTop() {
    const manage = S.can_manage;
    const num = (name, key, hint) => h('label', {}, name, h('input', { type: 'number', min: 0, value: S[key], disabled: !manage, class: 'short', on: { change: guard(box, async ev => { await api('PUT', '/alerts/settings', { [key]: parseInt(ev.target.value, 10) }); notice(box, 'Saved', true); }) } }), h('span', { class: 'mut' }, ' ' + hint));
    top.replaceChildren(h('h3', {}, 'Alerts'),
      h('div', { class: 'msg warn' }, S.notice),
      S.active.length ? h('div', {}, h('h4', {}, 'Active now'), h('table', {}, h('tbody', {}, S.active.map(a => h('tr', {}, h('td', {}, lvl(a.level)), h('td', {}, a.title), h('td', { class: 'mono' }, a.component), h('td', { class: 'mut' }, a.detail), h('td', { class: 'mut' }, 'since ' + fmtS(a.since))))))) : h('p', { class: 'mut' }, 'Nothing is alerting right now.'),
      h('h4', {}, 'What is watched'),
      h('table', {}, h('tbody', {}, S.kinds.map(k => h('tr', {}, h('td', {}, h('label', {}, h('input', { type: 'checkbox', checked: k.enabled, disabled: !manage, on: { change: guard(box, async ev => { await api('PUT', '/alerts/settings', { kinds: { [k.id]: ev.target.checked } }); notice(box, (ev.target.checked ? 'Enabled: ' : 'Disabled: ') + k.title, true); }) } }), ' ', k.title)), h('td', { class: 'mut' }, k.description))))),
      h('div', { class: 'row' }, num('Remind every (hours, 0 = never)', 'reminder_hours', 'while a problem lasts'), num('Queue size limit', 'queue_size_max', 'messages (0 = off)'), num('Failed logins limit', 'login_fail_max', 'in 10 minutes (0 = off)'), num('Key destination changes limit', 'key_changes_max', 'existing clients per key in 10 minutes (0 = off)'), num('Unauthorized attempts limit', 'unauth_max', 'connections in 10 minutes (0 = off)')));
  }
  function drawRcpt() {
    const manage = S.can_manage;
    const rows = R.items.map(x => h('tr', {},
      h('td', {}, x.label), h('td', {}, x.type === 'user' ? 'user ' + x.username : x.type), h('td', { class: 'mono' }, x.missing_address ? h('span', { class: 'tag bad' }, 'no address') : x.target),
      h('td', {}, h('div', { class: 'kinds' }, kindBoxes(x.kinds, (id, on) => {
        const next = on ? [...x.kinds, id] : x.kinds.filter(k => k !== id); x.kinds = next;
        if (manage) guard(box, async () => { await api('PATCH', '/alerts/recipients/' + x.id, { kinds: next }); notice(box, 'Saved', true); })();
      }))),
      h('td', {}, h('span', { class: 'tag ' + (x.disabled ? 'bad' : 'ok') }, x.disabled ? 'off' : 'on')),
      h('td', { class: 'acts' }, manage && [
        h('button', { class: 'sec', on: { click: guard(box, async () => { const r = await api('POST', '/alerts/recipients/' + x.id + '/test'); notice(box, r.ok ? 'Test sent to ' + x.label : 'Test failed: ' + r.error, r.ok); await drawHist(); }) } }, 'Send test'),
        x.type !== 'user' && h('button', { class: 'sec', on: { click: guard(box, async () => { const v = prompt(x.type === 'webhook' ? 'New webhook URL (https://…)' : 'New e-mail address'); if (v) { await api('PATCH', '/alerts/recipients/' + x.id, { target: v }); await load(); } }) } }, 'Change address'),
        h('button', { class: 'sec', on: { click: guard(box, async () => { await api('PATCH', '/alerts/recipients/' + x.id, { disabled: !x.disabled }); await load(); }) } }, x.disabled ? 'Turn on' : 'Turn off'),
        h('button', { class: 'danger', on: { click: guard(box, async () => { if (confirm('Delete recipient ' + x.label + '?')) { await api('DELETE', '/alerts/recipients/' + x.id); await load(); } }) } }, 'Delete')])));
    const kids = [h('h3', {}, 'Who receives what'),
      rows.length ? h('table', {}, h('thead', {}, h('tr', {}, ['Name', 'Channel', 'Address', 'Receives', 'Status', ''].map(t => h('th', {}, t)))), h('tbody', {}, rows)) : h('p', { class: 'mut' }, 'Nobody receives alerts yet: nothing is sent until you add a recipient.')];
    if (manage) {
      const type = h('select', {}, [['email', 'E-mail address'], ['webhook', 'Webhook (Slack, Teams, …)'], ['user', 'A user of this interface']].map(([v, t]) => h('option', { value: v }, t)));
      const label = h('input', { placeholder: 'name, e.g. On-call' }), target = h('input', { class: 'wide', placeholder: 'ops@example.com or https://hooks.example.com/…' });
      const user = h('select', {}, R.users.map(u => h('option', { value: u.id }, u.username + (u.has_email ? '' : ' (no e-mail yet)'))));
      let sel = ['service_down', 'queue', 'relay', 'disk'];
      const kindsBox = h('div', { class: 'kinds' }, kindBoxes(sel, (id, on) => { sel = on ? [...sel, id] : sel.filter(k => k !== id); }));
      const sync = () => { target.style.display = type.value === 'user' ? 'none' : ''; user.style.display = type.value === 'user' ? '' : 'none'; };
      type.addEventListener('change', sync);
      kids.push(h('h4', {}, 'Add a recipient'), h('div', { class: 'row' }, h('label', {}, 'Channel', type), h('label', {}, 'Name', label), h('label', {}, 'Address', target, user)), kindsBox,
        h('button', { on: { click: guard(box, async () => { await api('POST', '/alerts/recipients', { type: type.value, label: label.value, target: target.value, user_id: type.value === 'user' ? parseInt(user.value, 10) : 0, kinds: sel }); notice(box, 'Recipient added', true); await load(); }) } }, 'Add recipient'));
      setTimeout(sync, 0);
    }
    rc.replaceChildren(...kids);
  }
  async function drawHist() {
    const d = await api('GET', '/alerts/history');
    hist.replaceChildren(h('h3', {}, 'Recent alerts (30 days)'), d.items.length ? h('table', {}, h('thead', {}, h('tr', {}, ['Time', 'State', 'Alert', 'Detail', 'To', 'Result'].map(t => h('th', {}, t)))),
      h('tbody', {}, d.items.map(x => h('tr', {}, h('td', {}, fmtS(x.ts)), h('td', {}, x.state, ' ', lvl(x.level)), h('td', {}, x.title), h('td', { class: 'mut' }, x.detail), h('td', {}, x.recipient + ' (' + x.channel + ')'),
        h('td', {}, h('span', { class: 'tag ' + (x.result === 'sent' ? 'ok' : 'bad') }, x.result)))))) : h('p', { class: 'mut' }, 'No alert has been sent yet.'));
  }
  main.replaceChildren(box, top, rc, hist);
  await load();
}

// ---------- trusted login addresses (never throttled; still need the right username and password) ----------
async function trustedView(main) {
  const box = h('div'), card = h('div', { class: 'card' }), mine = h('p', { class: 'mut' });
  const n = h('input'), c = h('input', { placeholder: '203.0.113.5, 10.0.0.0/24' });
  async function load() {
    const d = await api('GET', '/trusted-logins');
    mine.textContent = 'Your address as AliasBox sees it: ' + d.your_ip;
    if (!c.value) c.value = d.your_ip;
    card.replaceChildren(h('table', {}, h('thead', {}, h('tr', {}, ['Name', 'Trusted IPs', 'Status', ''].map(x => h('th', {}, x)))), h('tbody', {}, d.items.map(x => h('tr', {},
      h('td', {}, x.name), h('td', { class: 'mono' }, x.cidrs),
      h('td', {}, h('span', { class: 'tag ' + (x.disabled ? 'bad' : 'ok') }, x.disabled ? 'disabled' : 'active')),
      h('td', { class: 'acts' },
        h('button', { class: 'sec', on: { click: guard(box, async () => { const v = prompt('Trusted IPs/CIDRs (comma separated)', x.cidrs); if (v !== null) { await api('PATCH', '/trusted-logins/' + x.id, { cidrs: v }); await load(); } }) } }, 'Edit IPs'),
        h('button', { class: 'sec', on: { click: guard(box, async () => { await api('PATCH', '/trusted-logins/' + x.id, { disabled: !x.disabled }); await load(); }) } }, x.disabled ? 'Enable' : 'Disable'),
        h('button', { class: 'danger', on: { click: guard(box, async () => { if (confirm('Delete ' + x.name + '?')) { await api('DELETE', '/trusted-logins/' + x.id); await load(); } }) } }, 'Delete')))))));
  }
  main.replaceChildren(box, h('div', { class: 'card' }, h('h3', {}, 'Trusted login addresses'),
    h('p', { class: 'mut' }, 'Logins from these addresses are never locked out by the failed-login throttle, so nobody can keep you out by failing logins for your username. The right username and password are still required. Use your office or VPN addresses only.'), mine,
    h('div', { class: 'row' }, h('label', {}, 'Name', n), h('label', {}, 'Trusted IPs / CIDRs', c),
      h('button', { on: { click: guard(box, async () => { await api('POST', '/trusted-logins', { name: n.value, cidrs: c.value }); notice(box, 'Trusted address added', true); n.value = c.value = ''; await load(); }) } }, 'Add'))), card);
  await load();
}

// ---------- certificates: replace the web UI / inbound SMTP certificate (upload certificate + key, PKCS#12, or a signed request) ----------
const readFileBuf = f => new Promise((ok, no) => { const r = new FileReader(); r.onload = () => ok(r.result); r.onerror = () => no(new Error('cannot read ' + f.name)); r.readAsArrayBuffer(f); });
const toB64 = buf => { let s = ''; const a = new Uint8Array(buf); for (let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode.apply(null, a.subarray(i, i + 0x8000)); return btoa(s); };
// a certificate file is PEM text or DER bytes (.cer): send PEM as text, DER as base64
async function certPart(file, pasted) {
  if (file) { const buf = await readFileBuf(file); const t = new TextDecoder('utf-8').decode(buf); return t.includes('-----BEGIN') ? { pem: t } : { b64: toB64(buf) }; }
  return pasted && pasted.trim() ? { pem: pasted } : null;
}
async function textPart(file, pasted) { return file ? new TextDecoder('utf-8').decode(await readFileBuf(file)) : (pasted || ''); }

async function certsView(main) {
  const box = h('div'), targetsBox = h('div'), wizard = h('div', { class: 'card' }), csrBox = h('div', { class: 'card' });
  let info = null;
  const fileIn = accept => h('input', { type: 'file', accept });
  const area = ph => h('textarea', { rows: 3, placeholder: ph, class: 'mono wide' });
  const kv = (k, v) => h('tr', {}, h('td', { class: 'mut' }, k), h('td', { class: 'mono' }, v));
  const dateOf = s => s ? new Date(s).toLocaleDateString() : '-';
  const summaryTable = s => h('table', {}, h('tbody', {},
    kv('Subject', s.subject), kv('Names (SAN)', (s.sans || []).join(', ') || '-'), kv('Issuer', s.issuer),
    kv('Valid', dateOf(s.not_before) + ' to ' + dateOf(s.not_after) + ' (' + s.days_left + ' days left)'),
    kv('Key', s.key_type + ' ' + s.key_bits + ' bits, ' + s.signature_algorithm), kv('Chain', s.chain_length + ' certificate(s)' + (s.self_signed ? ', self-signed' : s.publicly_trusted ? ', publicly trusted' : '')),
    kv('SHA-256 fingerprint', s.fingerprint_sha256 || s.fingerprint)));

  function backupRow(t, b) {
    const undo = guard(box, async () => {
      if (!confirm('Roll back the ' + t.label + ' certificate to this one?\n\n' + t.plan)) return;
      const r = (await api('POST', '/certificates/rollback', { target: t.target, backup_id: b.id })).result;
      notice(box, r.applied ? 'Rolled back. ' + (r.verified || '') : 'Rollback failed: ' + r.error, r.applied);
      await load();
    });
    return h('tr', {}, h('td', { class: 'mono' }, b.subject || '?'), h('td', {}, 'valid until ' + dateOf(b.not_after)),
      h('td', { class: 'mono' }, (b.fingerprint_sha256 || '').slice(0, 23) + '…'),
      h('td', {}, t.configured && t.writable && h('button', { class: 'sec', on: { click: undo } }, 'Roll back')));
  }

  function targetCard(t) {
    const env = t.target === 'web' ? 'ALIASBOX_HTTP_CERT and ALIASBOX_HTTP_KEY' : 'ALIASBOX_SMTP_TLS_CERT and ALIASBOX_SMTP_TLS_KEY';
    const cur = t.current && (t.current.error ? h('p', { class: 'msg err' }, t.current.error) : summaryTable(t.current.summary));
    const backups = t.backups.length > 0 && h('div', {}, h('p', { class: 'mut' }, 'Earlier certificates (kept for rollback):'),
      h('table', {}, h('tbody', {}, t.backups.map(b => backupRow(t, b)))));
    return h('div', { class: 'card' }, h('h3', {}, t.label),
      !t.configured && h('p', { class: 'mut' }, 'Not configured here. Set ' + env + ' to manage this certificate from this page.'),
      t.configured && !t.writable && h('p', { class: 'msg err' }, 'AliasBox cannot write the certificate files: give the AliasBox service user write access to their directories.'),
      cur, backups);
  }

  function renderTargets() { targetsBox.replaceChildren(...info.targets.map(targetCard)); }

  function renderWizard() {
    const mode = h('select', {}, [['pem', 'Certificate + private key (PEM / DER)'], ['p12', 'PKCS#12 bundle (.pfx / .p12)'], ['pending', 'Signed certificate for a pending request (key stays on the server)']].map(([v, l]) => h('option', { value: v }, l)));
    const cert = fileIn('.crt,.pem,.cer,.der'), certTxt = area('…or paste the certificate (PEM)'), chain = fileIn('.crt,.pem,.cer'), chainTxt = area('…or paste the intermediate / chain certificates (PEM, optional)');
    const key = fileIn('.key,.pem'), keyTxt = area('…or paste the private key (PEM)'), keyPass = h('input', { type: 'password', autocomplete: 'off', placeholder: 'only if the key is encrypted' });
    const pfx = fileIn('.pfx,.p12'), pfxPass = h('input', { type: 'password', autocomplete: 'off' });
    const pending = h('select', {}, info.pending_csr.map(c => h('option', { value: c.id }, c.names.join(', ') + ' (' + dateOf(c.created_at) + ')')));
    const result = h('div');
    const row = (label, ...els) => h('div', {}, h('label', {}, label, ...els), h('p'));
    const parts = {
      pem: h('div', {}, row('Certificate file', cert), certTxt, h('p'), row('Chain / intermediate file (optional)', chain), chainTxt, h('p'), row('Private key file', key), keyTxt, h('p'), row('Key passphrase', keyPass)),
      p12: h('div', {}, row('PKCS#12 file', pfx), row('Password', pfxPass)),
      pending: h('div', {}, row('Pending request', pending), row('Signed certificate file', cert.cloneNode(true)), chainTxt.cloneNode(true)),
    };
    const show = () => { for (const [k, el] of Object.entries(parts)) el.style.display = k === mode.value ? '' : 'none'; };
    mode.addEventListener('change', show);
    const warnKey = !info.can_upload_keys && h('p', { class: 'msg err' }, 'This connection is plain HTTP over the network: private keys cannot be uploaded here. Open AliasBox over HTTPS (or through your TLS proxy) first. Signed certificates for a pending request and certificates without keys are fine.');

    async function check() {
      result.replaceChildren();
      const body = {};
      if (mode.value === 'p12') {
        if (!pfx.files[0]) throw new Error('choose the .pfx / .p12 file');
        body.p12_b64 = toB64(await readFileBuf(pfx.files[0])); body.p12_pass = pfxPass.value;
      } else {
        const pc = mode.value === 'pending' ? parts.pending.querySelector('input[type=file]') : cert;
        const c = await certPart(pc.files[0], certTxt.value);
        if (!c) throw new Error('choose or paste the certificate');
        if (c.pem) body.cert_pem = c.pem; else body.cert_b64 = c.b64;
        const ch = await textPart(chain.files[0], mode.value === 'pending' ? parts.pending.querySelector('textarea').value : chainTxt.value);
        if (ch) body.chain_pem = ch;
        if (mode.value === 'pem') { body.key_pem = await textPart(key.files[0], keyTxt.value); body.key_pass = keyPass.value; if (!body.key_pem) throw new Error('choose or paste the private key'); }
        else body.pending_id = pending.value;
      }
      const r = await api('POST', '/certificates/stage', body);
      keyPass.value = ''; pfxPass.value = ''; keyTxt.value = '';   // secrets do not stay in the form
      const out = [];
      if (r.errors.length) out.push(h('div', { class: 'msg err' }, h('b', {}, 'This certificate cannot be installed:'), h('ul', {}, r.errors.map(e => h('li', {}, e)))));
      if (r.summary) out.push(summaryTable(r.summary));
      if (r.warnings.length) out.push(h('div', { class: 'msg' }, h('b', {}, 'Warnings:'), h('ul', {}, r.warnings.map(w => h('li', {}, w)))));
      if (r.token) {
        const ack = r.warnings.length ? h('input', { type: 'checkbox' }) : null;
        const boxes = r.targets.map(t => ({ t, cb: h('input', { type: 'checkbox', disabled: !(t.configured && t.writable) }) }));
        const go = h('button', {}, 'Install');
        out.push(h('h4', {}, 'Where do you want to install it?'),
          ...boxes.map(({ t, cb }) => h('div', {}, h('label', {}, cb, ' ', info.targets.find(x => x.target === t.target).label), h('div', { class: 'mut' }, t.configured ? (t.writable ? t.plan : 'AliasBox cannot write these certificate files.') : 'Not configured: set the certificate and key paths in the environment file first.'), h('p'))),
          ack && h('label', {}, ack, ' I have read the warnings and want to install this certificate anyway'), ack && h('p'),
          h('p', { class: 'mut' }, 'The current certificate is saved first, so you can roll back from the list above.'), go);
        go.addEventListener('click', guard(box, async () => {
          const targets = boxes.filter(b => b.cb.checked).map(b => b.t.target);
          if (!targets.length) throw new Error('tick at least one place to install it');
          if (ack && !ack.checked) throw new Error('acknowledge the warnings first');
          go.disabled = true;
          const res = (await api('POST', '/certificates/install', { token: r.token, targets, accept_warnings: !!(ack && ack.checked) })).results;
          result.replaceChildren(h('div', { class: 'card' }, h('h4', {}, 'Result'), ...res.map(x => h('p', { class: x.applied ? 'msg ok' : 'msg err' }, (x.applied ? 'Installed on ' : 'FAILED on ') + x.target + (x.applied ? '. ' + (x.verified || '') : ': ' + x.error)))));
          await load();
        }));
      }
      result.replaceChildren(...out);
    }
    wizard.replaceChildren(h('h3', {}, 'Replace a certificate'), h('p', { class: 'mut' }, 'Upload the certificate you received from your CA together with its private key (or a PKCS#12 bundle). AliasBox checks it first, shows what will be reloaded, and keeps the old one for rollback. Private keys are only accepted over HTTPS and are never shown again.'),
      warnKey, row('What do you have?', mode), parts.pem, parts.p12, parts.pending, h('button', { on: { click: guard(box, check) } }, 'Check certificate'), h('p'), result);
    show();
    if (!info.pending_csr.length) mode.querySelector('option[value=pending]').disabled = true;
  }

  function renderCSR() {
    const names = h('input', { placeholder: 'mx.example.com, admin.example.com' }), kt = h('select', {}, [['ecdsa-p256', 'ECDSA P-256 (recommended)'], ['rsa-3072', 'RSA 3072']].map(([v, l]) => h('option', { value: v }, l)));
    const out = h('div');
    csrBox.replaceChildren(h('h3', {}, 'Create a signing request (CSR)'), h('p', { class: 'mut' }, 'Prefer that the private key never leaves the server? Create a request here, give it to your CA, then install the signed certificate with the option "Signed certificate for a pending request" above.'),
      h('div', { class: 'row' }, h('label', {}, 'Host names / IPs', names), h('label', {}, 'Key', kt), h('button', { on: { click: guard(box, async () => {
        const r = await api('POST', '/certificates/csr', { names: names.value.split(',').map(s => s.trim()).filter(Boolean), key_type: kt.value });
        out.replaceChildren(h('p', {}, 'Send this request to your CA:'), h('textarea', { rows: 8, readonly: true, class: 'mono wide' }, r.csr_pem)); await load();
      }) } }, 'Create request')), out,
      info.pending_csr.length > 0 && h('div', {}, h('p', { class: 'mut' }, 'Pending requests (their keys are on the server):'), h('table', {}, h('tbody', {}, info.pending_csr.map(c => h('tr', {}, h('td', { class: 'mono' }, c.names.join(', ')), h('td', {}, c.key_type), h('td', {}, dateOf(c.created_at)),
        h('td', {}, h('button', { class: 'danger', on: { click: guard(box, async () => { if (confirm('Delete this request and its key?')) { await api('DELETE', '/certificates/csr/' + c.id); await load(); } }) } }, 'Delete'))))))));
  }

  async function load() { info = await api('GET', '/certificates'); renderTargets(); renderWizard(); renderCSR(); }
  main.replaceChildren(box, targetsBox, wizard, csrBox);
  await load();
}

async function keys(main) {
  const box = h('div'), card = h('div', { class: 'card' });
  const n = h('input'), role = h('select', {}, ['integration', 'monitor', 'admin', 'auditor', 'superadmin'].map(r => h('option', {}, r)));
  const ips = h('input', { placeholder: 'address of your sending system, e.g. 203.0.113.5 (empty = any address)' }), lim = h('input', { type: 'number', min: 0, value: 10000, class: 'short' });
  async function load() {
    const d = await api('GET', '/apikeys');
    card.replaceChildren(h('table', {}, h('thead', {}, h('tr', {}, ['Name', 'Role', 'Allowed from', 'Changes per hour', 'Last used', 'Status', ''].map(x => h('th', {}, x)))), h('tbody', {}, d.items.map(x => h('tr', {},
      h('td', {}, x.name), h('td', {}, x.role),
      h('td', { class: 'mono' }, x.allowed_ips || h('span', { class: 'tag warn' }, 'any address')),
      h('td', {}, (x.write_per_hour ? x.changes_last_hour + ' / ' + x.write_per_hour : 'no limit')),
      h('td', {}, fmtS(x.last_used)), h('td', {}, h('span', { class: 'tag ' + (x.disabled ? 'bad' : 'ok') }, x.disabled ? 'disabled' : 'active')),
      h('td', { class: 'acts' },
        h('button', { class: 'sec', on: { click: guard(box, async () => { const v = prompt('Addresses this key may be used from (IPs or CIDRs, comma separated; empty = any address)', x.allowed_ips); if (v !== null) { await api('PATCH', '/apikeys/' + x.id, { allowed_ips: v }); await load(); } }) } }, 'Allowed IPs'),
        h('button', { class: 'sec', on: { click: guard(box, async () => { const v = prompt('Changes per hour this key may make (a bulk call counts one per client; 0 = no limit)', x.write_per_hour); if (v !== null) { await api('PATCH', '/apikeys/' + x.id, { write_per_hour: parseInt(v, 10) }); await load(); } }) } }, 'Limit'),
        h('button', { class: 'sec', on: { click: guard(box, async () => { await api('PATCH', '/apikeys/' + x.id, { disabled: !x.disabled }); await load(); }) } }, x.disabled ? 'Enable' : 'Disable'),
        h('button', { class: 'danger', on: { click: guard(box, async () => { if (confirm('Delete key ' + x.name + '?')) { await api('DELETE', '/apikeys/' + x.id); await load(); } }) } }, 'Delete')))))));
  }
  main.replaceChildren(box, h('div', { class: 'card' }, h('h3', {}, 'API keys (for your sending systems to call the REST API: Authorization: Bearer <key>)'),
    h('p', { class: 'mut' }, 'A leaked key can create clients and change where a client\'s mail goes. Limit it to the address your sending system calls from, and cap how many changes it can make per hour. An alert (see Alerts) fires when one key changes the destinations of many existing clients.'),
    h('div', { class: 'row' }, h('label', {}, 'Name', n), h('label', {}, 'Role', role), h('label', {}, 'Allowed from (IPs / CIDRs)', ips), h('label', {}, 'Changes per hour (0 = no limit)', lim),
      h('button', { on: { click: guard(box, async () => { const r = await api('POST', '/apikeys', { name: n.value, role: role.value, allowed_ips: ips.value, write_per_hour: parseInt(lim.value, 10) }); box.replaceChildren(secretBox('API key', [['key', r.key]])); n.value = ips.value = ''; await load(); }) } }, 'Create'))), card);
  await load();
}

render();
