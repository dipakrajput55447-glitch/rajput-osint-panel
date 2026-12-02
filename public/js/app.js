(() => {
'use strict';
let CSRF = '';
const $ = (s, r = document) => r.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const when = iso => iso ? new Date(iso).toLocaleString() : '—';
const S = { users: [], apis: [], news: [], maint: false, logQ: '', logOffset: 0 };

async function api(method, url, body) {
  const opt = { method, credentials: 'same-origin',
    headers: { 'X-CSRF-Token': CSRF, 'Content-Type': 'application/json' } };
  if (body !== undefined) opt.body = JSON.stringify(body);
  const r = await fetch(url, opt);
  let data = {};
  try { data = await r.json(); } catch (e) {}
  if (r.status === 401) { location.href = '/'; throw new Error('Session expired'); }
  if (!r.ok) throw new Error(data.error || ('Error ' + r.status));
  return data;
}
let toastT;
function toast(msg, bad) {
  const t = $('#toast');
  t.textContent = msg; t.className = 'toast' + (bad ? ' err' : '');
  clearTimeout(toastT); toastT = setTimeout(() => t.classList.add('hidden'), 3200);
}
async function run(fn) { try { return await fn(); } catch (e) { toast(e.message, true); } }
function openModal(title, html) { $('#mtitle').textContent = title; $('#mbody').innerHTML = html; $('#modal').classList.remove('hidden'); }
function closeModal() { $('#modal').classList.add('hidden'); $('#mbody').innerHTML = ''; }
async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast('Copied'); }
  catch (e) { toast('Long-press the text to copy', true); }
}
const pill = (t, c) => `<span class="pill ${c}">${esc(t)}</span>`;
const formObj = f => Object.fromEntries(new FormData(f).entries());

/* ---------------------------------------------------------------- views */
const loaders = { home: loadHome, users: loadUsers, codes: loadCodes, apis: loadApis, news: loadNews, logs: () => loadLogs(true) };
function show(v) {
  document.querySelectorAll('.view').forEach(x => x.classList.toggle('active', x.id === 'view-' + v));
  document.querySelectorAll('.nav button').forEach(b => b.classList.toggle('active', b.dataset.view === v));
  run(loaders[v]); window.scrollTo(0, 0);
}

/* ----------------------------------------------------------------- home */
function setMaintUI(on) {
  S.maint = on;
  const b = $('#maint-toggle');
  b.textContent = on ? 'MAINTENANCE: ON' : 'MAINTENANCE: OFF';
  b.classList.toggle('on', on);
  const p = $('#maint-pill');
  p.textContent = on ? 'MAINTENANCE' : 'LIVE';
  p.className = 'pill ' + (on ? 'warn' : 'ok');
}
async function loadHome() {
  const s = await api('GET', '/api/admin/stats');
  const cards = [
    ['Users', s.users_total, 'red'], ['Active', s.users_active], ['Suspended', s.users_suspended],
    ['Regular credits', s.regular_credits], ['Premium credits', s.premium_credits, 'red'],
    ['Codes unused', s.codes_unused], ['Codes redeemed', s.codes_redeemed], ['Codes total', s.codes_total],
    ['APIs enabled', s.apis_enabled + '/' + s.apis_total], ['Live news', s.news_active],
    ['Actions 24h', s.actions_24h], ['Status', s.maintenance ? 'MAINT' : 'LIVE', 'red'],
  ];
  $('#stats').innerHTML = cards.map(([l, v, c]) =>
    `<div class="stat ${c || ''}"><span>${esc(l)}</span><b>${esc(v)}</b></div>`).join('');
  setMaintUI(s.maintenance);
  $('[data-form=maint] [name=message]').value = s.maintenance_message || '';
}

/* ---------------------------------------------------------------- users */
async function loadUsers() {
  const q = $('#user-q').value.trim();
  const d = await api('GET', '/api/admin/users?q=' + encodeURIComponent(q));
  S.users = d.users;
  $('#users').innerHTML = d.users.length ? d.users.map(u => `
    <div class="item">
      <div class="t"><b>${esc(u.user_id)}</b>${pill(u.status.toUpperCase(), u.status === 'active' ? 'ok' : 'bad')}</div>
      <div class="m">${esc(u.label || 'no label')} · R: <b>${u.regular_credits}</b> · P: <b>${u.premium_credits}</b><br>
        created ${esc(when(u.created_at))}</div>
      <div class="acts">
        <button class="btn sm" data-action="user-credits" data-id="${u.id}">Credits</button>
        <button class="btn sm" data-action="user-status" data-id="${u.id}" data-v="${u.status === 'active' ? 'suspended' : 'active'}">${u.status === 'active' ? 'Suspend' : 'Activate'}</button>
        <button class="btn sm" data-action="user-reset" data-id="${u.id}">Reset PW</button>
        <button class="btn sm danger" data-action="user-del" data-id="${u.id}">Remove</button>
      </div>
    </div>`).join('') : '<p class="fine">No users yet.</p>';
}
function showCreds(list, title) {
  const text = list.map(c => `ID: ${c.user_id}\nPassword: ${c.password}`).join('\n\n');
  openModal(title, `<p class="fine bad-t">Passwords are shown ONCE. Copy them now.</p>
    <div class="mono-box" id="creds">${esc(text)}</div>
    <button class="btn primary block" data-action="copy-creds">Copy</button>`);
  S.credText = text;
}

/* ---------------------------------------------------------------- codes */
async function loadCodes() {
  const d = await api('GET', '/api/admin/codes?status=' + $('#code-filter').value);
  $('#codes').innerHTML = d.codes.length ? d.codes.map(c => `
    <div class="item">
      <div class="t"><b>${esc(c.code)}</b>${pill(c.status.toUpperCase(), c.status === 'unused' ? 'ok' : c.status === 'redeemed' ? 'mut' : 'bad')}</div>
      <div class="m">${c.amount} ${esc(c.credit_type)} credits${c.redeemed_by ? ' · used by ' + esc(c.redeemed_by) : ''}</div>
      <div class="acts">
        <button class="btn sm" data-action="copy" data-text="${esc(c.code)}">Copy</button>
        ${c.status === 'unused' ? `<button class="btn sm danger" data-action="code-revoke" data-id="${c.id}">Revoke</button>` : ''}
      </div>
    </div>`).join('') : '<p class="fine">No codes.</p>';
}

/* ----------------------------------------------------------------- APIs */
async function loadApis() {
  const d = await api('GET', '/api/admin/apis');
  S.apis = d.apis;
  $('#apis').innerHTML = d.apis.length ? d.apis.map(a => {
    const t = a.last_test_at
      ? `${a.last_test_ok ? '<span class="ok-t">OK</span>' : '<span class="bad-t">FAIL</span>'} ${a.last_test_code || ''} ${a.last_test_ms != null ? a.last_test_ms + 'ms' : ''} · ${esc(when(a.last_test_at))}`
      : 'never tested';
    const key = a.auth_type === 'none' ? 'no key' : `${esc(a.key_env_var)} ${a.key_configured ? '<span class="ok-t">set</span>' : '<span class="bad-t">missing</span>'}`;
    return `<div class="item">
      <div class="t"><b>${esc(a.name)}</b>${pill(a.enabled ? 'ENABLED' : 'DISABLED', a.enabled ? 'ok' : 'bad')}</div>
      <div class="m">${esc(a.method)} ${esc(a.base_url)}<br>Auth: ${esc(a.auth_type)} · ${key}<br>Test: ${t}${a.notes ? '<br>' + esc(a.notes) : ''}</div>
      <div class="acts">
        <button class="btn sm primary" data-action="api-test" data-id="${a.id}">Test</button>
        <button class="btn sm" data-action="api-edit" data-id="${a.id}">Edit</button>
        <button class="btn sm" data-action="api-toggle" data-id="${a.id}">${a.enabled ? 'Disable' : 'Enable'}</button>
        <button class="btn sm danger" data-action="api-del" data-id="${a.id}">Delete</button>
      </div></div>`;
  }).join('') : '<p class="fine">No APIs configured.</p>';
}
function apiForm(a) {
  a = a || { method: 'GET', auth_type: 'none', timeout: 10 };
  const sel = (v, cur) => v === cur ? 'selected' : '';
  openModal(a.id ? 'Edit API' : 'Add API', `
    <form data-form="apisave"><input type="hidden" name="id" value="${a.id || ''}">
      <label>Name</label><input name="name" required maxlength="80" value="${esc(a.name)}">
      <label>Base URL (https only)</label><input name="base_url" required type="url" value="${esc(a.base_url)}">
      <div class="row"><div class="grow"><label>Method</label>
        <select name="method"><option ${sel('GET', a.method)}>GET</option><option ${sel('POST', a.method)}>POST</option></select></div>
      <div class="grow"><label>Timeout (s)</label><input name="timeout" type="number" min="1" max="30" value="${a.timeout}"></div></div>
      <label>Auth type</label>
      <select name="auth_type"><option value="none" ${sel('none', a.auth_type)}>None</option>
        <option value="header" ${sel('header', a.auth_type)}>Header</option>
        <option value="query" ${sel('query', a.auth_type)}>Query param</option>
        <option value="bearer" ${sel('bearer', a.auth_type)}>Bearer token</option></select>
      <label>Header / param name (e.g. X-API-Key)</label><input name="auth_name" maxlength="64" value="${esc(a.auth_name)}">
      <label>Key ENV variable name (e.g. EXAMPLE_API_KEY)</label><input name="key_env_var" maxlength="64" value="${esc(a.key_env_var)}" autocapitalize="characters">
      <label>Notes</label><input name="notes" maxlength="300" value="${esc(a.notes)}">
      <p class="fine">Never paste the real key here. Set it in Render → Environment.</p>
      <button class="btn primary block" type="submit">Save API</button>
    </form>`);
}

/* ----------------------------------------------------------------- news */
async function loadNews() {
  const d = await api('GET', '/api/admin/announcements');
  S.news = d.announcements;
  $('#news').innerHTML = d.announcements.length ? d.announcements.map(n => `
    <div class="item">
      <div class="t"><b>${esc(n.title)}</b>${pill(n.active ? n.level.toUpperCase() : 'HIDDEN', !n.active ? 'mut' : n.level === 'critical' ? 'bad' : n.level === 'warning' ? 'warn' : 'ok')}</div>
      <div class="m">${esc(n.body)}<br>${esc(when(n.created_at))}</div>
      <div class="acts">
        <button class="btn sm" data-action="news-edit" data-id="${n.id}">Edit</button>
        <button class="btn sm" data-action="news-toggle" data-id="${n.id}">${n.active ? 'Hide' : 'Show'}</button>
        <button class="btn sm danger" data-action="news-del" data-id="${n.id}">Delete</button>
      </div></div>`).join('') : '<p class="fine">No announcements.</p>';
}
function newsForm(n) {
  n = n || { level: 'info' };
  const sel = v => v === n.level ? 'selected' : '';
  openModal(n.id ? 'Edit Announcement' : 'New Announcement', `
    <form data-form="newssave"><input type="hidden" name="id" value="${n.id || ''}">
      <label>Title</label><input name="title" required maxlength="120" value="${esc(n.title)}">
      <label>Message</label><textarea name="body" maxlength="2000">${esc(n.body)}</textarea>
      <label>Level</label><select name="level"><option ${sel('info')}>info</option><option ${sel('warning')}>warning</option><option ${sel('critical')}>critical</option></select>
      <button class="btn primary block" type="submit">Save</button>
    </form>`);
}

/* ----------------------------------------------------------------- logs */
async function loadLogs(reset) {
  if (reset) { S.logOffset = 0; $('#logs').innerHTML = ''; }
  const d = await api('GET', `/api/admin/logs?offset=${S.logOffset}&q=${encodeURIComponent(S.logQ)}`);
  S.logOffset = d.next_offset;
  $('#logs').insertAdjacentHTML('beforeend', d.logs.map(l => `
    <div class="item"><div class="t"><b>${esc(l.action)}</b><span class="fine">${esc(when(l.created_at))}</span></div>
    <div class="m">${esc(l.admin)} · ${esc(l.ip)}<br>${esc(l.details)}</div></div>`).join(''));
  $('#logs-more').classList.toggle('hidden', !d.has_more);
}

/* ------------------------------------------------------------- actions */
const byId = (arr, id) => arr.find(x => x.id === Number(id));
const actions = {
  'modal-close': closeModal,
  'logout': () => run(async () => { await api('POST', '/api/admin/logout'); location.href = '/'; }),
  'copy': el => copy(el.dataset.text),
  'copy-creds': () => copy(S.credText),
  'maint-flip': () => setMaintUI(!S.maint),
  'user-new': () => openModal('Generate Users', `
    <form data-form="usergen">
      <label>Label (optional)</label><input name="label" maxlength="64">
      <div class="row"><div class="grow"><label>Regular credits</label><input name="regular_credits" type="number" min="0" value="0"></div>
      <div class="grow"><label>Premium credits</label><input name="premium_credits" type="number" min="0" value="0"></div></div>
      <label>How many accounts (1-50)</label><input name="count" type="number" min="1" max="50" value="1">
      <button class="btn primary block" type="submit">Generate ID & Password</button></form>`),
  'user-credits': el => openModal('Manage Credits', `
    <form data-form="credits" data-id="${el.dataset.id}">
      <label>Type</label><select name="type"><option value="regular">Regular</option><option value="premium">Premium</option></select>
      <label>Action</label><select name="action"><option value="add">Add</option><option value="remove">Remove</option><option value="set">Set exact</option></select>
      <label>Amount</label><input name="amount" type="number" min="0" required>
      <button class="btn primary block" type="submit">Apply</button></form>`),
  'user-status': el => run(async () => { await api('POST', `/api/admin/users/${el.dataset.id}/status`, { status: el.dataset.v }); toast('Updated'); loadUsers(); }),
  'user-reset': el => confirm('Reset this user\'s password?') && run(async () => {
    const d = await api('POST', `/api/admin/users/${el.dataset.id}/reset-password`); showCreds([d], 'New Password'); }),
  'user-del': el => confirm('Permanently remove this user?') && run(async () => { await api('DELETE', `/api/admin/users/${el.dataset.id}`); toast('Removed'); loadUsers(); }),
  'code-revoke': el => run(async () => { await api('POST', `/api/admin/codes/${el.dataset.id}/revoke`); toast('Revoked'); loadCodes(); }),
  'copy-codes': () => copy(S.codeText),
  'api-new': () => apiForm(),
  'api-edit': el => apiForm(byId(S.apis, el.dataset.id)),
  'api-toggle': el => run(async () => { await api('POST', `/api/admin/apis/${el.dataset.id}/toggle`); loadApis(); }),
  'api-del': el => confirm('Delete this API?') && run(async () => { await api('DELETE', `/api/admin/apis/${el.dataset.id}`); loadApis(); }),
  'api-test': el => run(async () => {
    toast('Testing…');
    const d = await api('POST', `/api/admin/apis/${el.dataset.id}/test`);
    const r = d.result;
    toast(r.ok ? `OK ${r.status_code} · ${r.ms}ms · ${r.bytes}B` : 'Failed: ' + (r.error || ('HTTP ' + r.status_code)), !r.ok);
    loadApis();
  }),
  'news-new': () => newsForm(),
  'news-edit': el => newsForm(byId(S.news, el.dataset.id)),
  'news-toggle': el => run(async () => { await api('POST', `/api/admin/announcements/${el.dataset.id}/toggle`); loadNews(); }),
  'news-del': el => confirm('Delete announcement?') && run(async () => { await api('DELETE', `/api/admin/announcements/${el.dataset.id}`); loadNews(); }),
  'logs-more': () => run(() => loadLogs(false)),
};

const forms = {
  maint: f => run(async () => {
    const d = await api('POST', '/api/admin/maintenance', { on: S.maint, message: f.message.value });
    setMaintUI(d.maintenance); toast('Maintenance ' + (d.maintenance ? 'ON' : 'OFF'));
  }),
  usergen: f => run(async () => {
    const d = await api('POST', '/api/admin/users', formObj(f));
    showCreds(d.created, 'Credentials Generated'); loadUsers();
  }),
  credits: f => run(async () => {
    await api('POST', `/api/admin/users/${f.dataset.id}/credits`, formObj(f));
    closeModal(); toast('Credits updated'); loadUsers();
  }),
  codegen: f => run(async () => {
    const d = await api('POST', '/api/admin/codes', formObj(f));
    S.codeText = d.codes.join('\n');
    const box = $('#code-result'); box.classList.remove('hidden');
    box.innerHTML = `<div class="mono-box">${esc(S.codeText)}</div><button type="button" class="btn block" data-action="copy-codes">Copy all (${d.codes.length})</button>`;
    toast(d.codes.length + ' code(s) created'); loadCodes();
  }),
  apisave: f => run(async () => {
    const o = formObj(f); const id = o.id; delete o.id;
    await api(id ? 'PUT' : 'POST', id ? `/api/admin/apis/${id}` : '/api/admin/apis', o);
    closeModal(); toast('API saved'); loadApis();
  }),
  newssave: f => run(async () => {
    const o = formObj(f); const id = o.id; delete o.id;
    await api(id ? 'PUT' : 'POST', id ? `/api/admin/announcements/${id}` : '/api/admin/announcements', o);
    closeModal(); toast('Saved'); loadNews();
  }),
  logsearch: f => { S.logQ = f.q.value.trim(); run(() => loadLogs(true)); },
};

document.addEventListener('click', e => {
  const nav = e.target.closest('.nav button');
  if (nav) return show(nav.dataset.view);
  const el = e.target.closest('[data-action]');
  if (el && actions[el.dataset.action]) actions[el.dataset.action](el);
  if (e.target.id === 'modal') closeModal();
});
document.addEventListener('submit', e => {
  const f = e.target.closest('[data-form]');
  if (f && forms[f.dataset.form]) { e.preventDefault(); forms[f.dataset.form](f); }
});
let qT;
$('#user-q').addEventListener('input', () => { clearTimeout(qT); qT = setTimeout(() => run(loadUsers), 350); });
$('#code-filter').addEventListener('change', () => run(loadCodes));

(async () => {
  try {
    const me = await api('GET', '/api/admin/me');
    CSRF = me.csrf;
    $('#admin-name').textContent = '@' + me.admin;
  } catch (e) { return; }
  show('home');
})();
})();
