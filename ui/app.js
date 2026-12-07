// ToolMarshal dashboard. Plain ES modules, no build step, no third-party code.
// All data from upstream servers (tool names, descriptions, arguments) is untrusted:
// it is only ever inserted with textContent via h(), never as HTML.

const $ = (s) => document.querySelector(s);
const state = { token: sessionStorage.getItem('tm-token') || '', overview: null, tools: [], policy: null, draftDirty: false, paused: false, view: 'overview', es: null };

function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'dataset') Object.assign(el.dataset, v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat(Infinity)) if (c != null && c !== false) el.append(c instanceof Node ? c : String(c));
  return el;
}
const pill = (v) => h('span', { class: `pill ${String(v).replace(/[^a-z0-9_-]/gi, '')}` }, String(v).replace(/_/g, ' '));
const short = (fp) => (fp ? fp.replace('sha256:', '').slice(0, 12) : '—');
const time = (iso) => (iso ? new Date(iso).toLocaleTimeString() : '');
const dateTime = (iso) => (iso ? new Date(iso).toLocaleString([], { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '');
const json = (v) => h('pre', { class: 'json' }, JSON.stringify(v, null, 2));
const empty = (t) => h('div', { class: 'empty' }, t);
function mount(sel, ...nodes) { const el = typeof sel === 'string' ? $(sel) : sel; el.replaceChildren(...nodes.flat(Infinity).filter((n) => n != null && n !== false)); return el; }

function toast(msg, kind = '') {
  const t = $('#toast');
  t.className = `toast ${kind}`;
  t.textContent = msg;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => t.classList.add('hidden'), 4500);
}

async function api(path, body) {
  const res = await fetch(path, {
    method: body === undefined ? 'GET' : 'POST',
    headers: { authorization: `Bearer ${state.token}`, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 401 || res.status === 403) {
    const msg = (await res.json().catch(() => ({}))).error || 'not authorised';
    if (path === '/api/whoami' || res.status === 401) { logout(msg); throw new Error(msg); }
    throw new Error(msg);
  }
  const data = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
  if (!res.ok) throw Object.assign(new Error(data.error || `HTTP ${res.status}`), { status: res.status, data });
  return data;
}

// ---------------------------------------------------------------- auth

function logout(msg) {
  sessionStorage.removeItem('tm-token');
  state.token = '';
  state.es?.abort();
  $('#app').classList.add('hidden');
  $('#login').classList.remove('hidden');
  $('#login-error').textContent = msg || '';
}

$('#login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  state.token = $('#token').value.trim();
  try {
    await start();
    sessionStorage.setItem('tm-token', state.token);
    $('#token').value = '';
  } catch (err) { $('#login-error').textContent = err.message; }
});
$('#logout').addEventListener('click', () => logout());

async function start() {
  const me = await api('/api/whoami');
  if (me.kind !== 'admin') throw new Error('this is not an admin token');
  $('#whoami').textContent = `${me.id} · v${me.version}`;
  $('#login').classList.add('hidden');
  $('#app').classList.remove('hidden');
  await refreshAll();
  connectEvents();
  route();
}

// ---------------------------------------------------------------- routing

function route() {
  const v = (location.hash.slice(1) || 'overview').split('?')[0];
  state.view = v;
  document.querySelectorAll('[data-panel]').forEach((p) => p.classList.toggle('active', p.dataset.panel === v));
  document.querySelectorAll('#nav a').forEach((a) => a.classList.toggle('active', a.dataset.view === v));
  const loaders = { overview: loadOverview, approvals: loadApprovals, decisions: loadDecisions, tools: loadTools, changes: loadChanges, policy: loadPolicy, simulate: loadSimulator, audit: () => searchAudit() };
  loaders[v]?.().catch((e) => toast(e.message, 'bad'));
}
window.addEventListener('hashchange', route);

async function refreshAll() {
  await loadOverview();
}

// ---------------------------------------------------------------- live events

async function connectEvents() {
  state.es?.abort();
  const ctrl = new AbortController();
  state.es = ctrl;
  const conn = $('#conn');
  try {
    const res = await fetch('/api/events', { headers: { authorization: `Bearer ${state.token}` }, signal: ctrl.signal });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    conn.className = 'conn live';
    $('#conn-text').textContent = 'live';
    const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
    let buf = '';
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += value;
      let i;
      while ((i = buf.indexOf('\n\n')) >= 0) {
        const chunk = buf.slice(0, i);
        buf = buf.slice(i + 2);
        const ev = /^event: (.*)$/m.exec(chunk)?.[1];
        const data = /^data: (.*)$/m.exec(chunk)?.[1];
        if (ev && data) onEvent(ev, JSON.parse(data));
      }
    }
    throw new Error('stream ended');
  } catch (e) {
    if (ctrl.signal.aborted) return;
    conn.className = 'conn down';
    $('#conn-text').textContent = 'reconnecting…';
    setTimeout(() => { if (state.token) connectEvents(); }, 2000);
  }
}

let debounce;
function onEvent(type, data) {
  if (type === 'decision' || type === 'outcome') addFeedItem(data, true);
  if (type === 'approval' && state.view === 'approvals') loadApprovals();
  if (type === 'tool-change') toast(`Tool definition ${data.change}: ${data.server}/${data.tool}${data.status === 'needs-review' ? ' (needs review)' : ''}`, data.status === 'needs-review' ? 'bad' : '');
  if (type === 'policy' && data.error) toast('Policy reload rejected; see the Policy page', 'bad');
  clearTimeout(debounce);
  debounce = setTimeout(() => {
    loadOverview().catch(() => {});
    if (state.view === 'tools') loadTools().catch(() => {});
    if (state.view === 'changes') loadChanges().catch(() => {});
    if (state.view === 'approvals' && type !== 'approval') loadApprovals().catch(() => {});
  }, 300);
}

// ---------------------------------------------------------------- overview

async function loadOverview() {
  const o = await api('/api/overview');
  state.overview = o;
  const d = o.decisions24h || {};
  setBadge('#badge-approvals', o.pendingApprovals);
  setBadge('#badge-quarantine', o.tools.quarantined);
  mount('#ov-sub', `Policy “${o.policy.name ?? '—'}” ${short(o.policy.version)} · started ${dateTime(o.startedAt)}`);
  const alerts = [];
  if (o.policy.error) alerts.push(h('div', { class: 'alert bad' }, h('strong', {}, 'The policy file has errors. '), o.policy.mode === 'deny-all' ? 'All calls are denied until it is fixed.' : 'The last valid policy stays in force.', ' ', h('a', { href: '#policy' }, 'Open the policy')));
  if (o.auditError) alerts.push(h('div', { class: 'alert bad' }, h('strong', {}, 'Audit writes are failing: '), o.auditError));
  if (o.pendingApprovals) alerts.push(h('div', { class: 'alert warn' }, `${o.pendingApprovals} call(s) waiting for approval. `, h('a', { href: '#approvals' }, 'Review')));
  if (o.tools.quarantined) alerts.push(h('div', { class: 'alert warn' }, `${o.tools.quarantined} tool(s) quarantined because their definition changed or is new. `, h('a', { href: '#changes' }, 'Review changes')));
  for (const u of o.upstreams.filter((x) => x.status !== 'ready')) alerts.push(h('div', { class: 'alert bad' }, h('strong', {}, `Upstream ${u.key} is ${u.status}. `), u.lastError || ''));
  mount('#ov-alerts', alerts);
  const stat = (v, l, cls = '') => h('div', { class: `stat ${cls}` }, h('div', { class: 'v' }, v ?? 0), h('div', { class: 'l' }, l));
  mount('#ov-stats',
    stat(d.allow, 'allowed (24 h)', 'ok'), stat(d.deny, 'denied (24 h)', 'bad'), stat(d.pending_approval, 'needed approval (24 h)', 'pending'),
    stat(o.pendingApprovals, 'waiting now', o.pendingApprovals ? 'pending' : ''), stat(o.tools.total, 'tools tracked'), stat(o.tools.quarantined, 'quarantined', o.tools.quarantined ? 'warn' : ''));
  mount('#ov-upstreams', upstreamTable(o.upstreams));
  mount('#ov-sessions', o.sessions.length ? h('table', {}, h('tr', {}, h('th', {}, 'Client'), h('th', {}, 'Connected'), h('th', {}, 'Last request')),
    o.sessions.map((s) => h('tr', {}, h('td', {}, h('strong', {}, s.clientId)), h('td', {}, dateTime(s.createdAt)), h('td', {}, time(s.lastSeen))))) : empty('No MCP sessions are open.'));
  const dec = await api('/api/decisions');
  mount('#ov-decisions', dec.decisions.length ? decisionTable(dec.decisions.slice(0, 8)) : empty('No calls yet. Connect an MCP client to /mcp.'));
}

function setBadge(sel, n) { const b = $(sel); b.textContent = n; b.classList.toggle('hidden', !n); }

function upstreamTable(ups) {
  return h('table', {}, h('tr', {}, h('th', {}, 'Server'), h('th', {}, 'Status'), h('th', {}, 'Transport'), h('th', {}, 'Protocol'), h('th', {}, 'Tools'), h('th', {}, '')),
    ups.map((u) => h('tr', {},
      h('td', {}, h('strong', {}, u.server), u.profile !== 'default' ? h('div', { class: 'muted small' }, `credentials for ${u.profile}`) : null, u.serverInfo ? h('div', { class: 'muted small' }, `${u.serverInfo.name} ${u.serverInfo.version}`) : null),
      h('td', {}, pill(u.status), u.lastError && u.status !== 'ready' ? h('div', { class: 'muted small' }, u.lastError) : null, u.nextRetryAt ? h('div', { class: 'muted small' }, `retry ${time(u.nextRetryAt)}`) : null),
      h('td', {}, u.transport), h('td', { class: 'mono' }, u.protocolVersion || '—'), h('td', {}, u.toolCount),
      h('td', {}, u.status === 'down' ? h('button', { class: 'btn small', onclick: async () => { await api('/api/upstreams/retry', { key: u.key }); toast('Reconnecting…'); } }, 'Retry now') : null))));
}

function decisionTable(rows) {
  return h('table', {}, h('tr', {}, h('th', {}, 'Time'), h('th', {}, 'Client'), h('th', {}, 'Tool'), h('th', {}, 'Decision'), h('th', {}, 'Reason')),
    rows.map((r) => h('tr', { class: 'click', onclick: () => showCall(r.call_id) }, h('td', { class: 'mono' }, time(r.ts)), h('td', {}, r.client_id || ''), h('td', { class: 'mono' }, r.server ? `${r.server}/${r.tool}` : r.detail?.exposedName || ''), h('td', {}, pill(r.decision)), h('td', { class: 'muted' }, r.reason || ''))));
}

// ---------------------------------------------------------------- decisions feed

async function loadDecisions() {
  const { decisions } = await api('/api/decisions');
  mount('#dec-list');
  decisions.slice(0, 100).reverse().forEach((d) => addFeedItem(d, false));
  if (!decisions.length) mount('#dec-list', empty('Waiting for calls…'));
}
$('#dec-pause').addEventListener('click', (e) => { state.paused = !state.paused; e.target.textContent = state.paused ? 'Resume' : 'Pause'; });
$('#dec-filter').addEventListener('change', loadDecisions);

function addFeedItem(r, live) {
  if (live && state.paused) return;
  const list = $('#dec-list');
  if (!list || (live && state.view !== 'decisions')) return;
  const f = $('#dec-filter').value;
  if (r.kind === 'decision' && f && r.decision !== f) return;
  if (r.kind === 'outcome' && f && f !== 'allow') return;
  list.querySelector('.empty')?.remove();
  const label = r.kind === 'outcome' ? r.outcome : r.decision;
  const item = h('div', { class: 'feed-item', onclick: () => showCall(r.call_id) },
    h('span', { class: 't' }, time(r.ts)),
    h('span', { class: 'who' }, r.client_id || '—'),
    h('div', { class: 'what' }, h('div', { class: 'mono' }, r.server ? `${r.server}/${r.tool}` : (r.detail?.exposedName || '—'), r.kind === 'outcome' && r.duration_ms != null ? h('span', { class: 'muted' }, `  ${r.duration_ms} ms`) : null),
      h('div', { class: 'reason' }, r.kind === 'outcome' ? `outcome: ${r.reason || label}` : (r.reason || ''))),
    pill(label));
  list.prepend(item);
  while (list.children.length > 300) list.lastChild.remove();
}

async function showCall(callId) {
  if (!callId) return;
  const { records } = await api(`/api/audit?callId=${encodeURIComponent(callId)}&limit=50`);
  const body = mount('#dlg-body', h('h2', {}, `Call ${callId}`), records.reverse().map((r) => h('div', { class: 'card' },
    h('div', { class: 'head' }, pill(r.decision || r.outcome || r.kind), ' ', h('span', { class: 'muted' }, `${r.kind} · ${dateTime(r.ts)} · #${r.seq}`)),
    h('dl', { class: 'kv' },
      h('dt', {}, 'Client'), h('dd', {}, r.client_id || '—', r.claimed_client ? h('span', { class: 'muted' }, ` (claimed: ${r.claimed_client})`) : ''),
      h('dt', {}, 'Tool'), h('dd', { class: 'mono' }, r.server ? `${r.server}/${r.tool}` : '—'),
      h('dt', {}, 'Rule'), h('dd', {}, r.rule_id || '—'),
      h('dt', {}, 'Reason'), h('dd', {}, r.reason || '—'),
      h('dt', {}, 'Policy version'), h('dd', { class: 'fp' }, short(r.policy_version)),
      h('dt', {}, 'Tool fingerprint'), h('dd', { class: 'fp' }, short(r.tool_fingerprint)),
      r.duration_ms != null ? [h('dt', {}, 'Duration'), h('dd', {}, `${r.duration_ms} ms`)] : null,
      h('dt', {}, 'Record hash'), h('dd', { class: 'fp' }, short(r.hash))),
    r.args ? [h('div', { class: 'muted small' }, 'Arguments (redacted)'), json(r.args)] : null)));
  body.closest('dialog').showModal();
}

// ---------------------------------------------------------------- approvals

async function loadApprovals() {
  const a = await api('/api/approvals');
  setBadge('#badge-approvals', a.pending.length);
  mount('#ap-pending', a.pending.length ? a.pending.map(approvalCard) : h('div', { class: 'card' }, empty('No calls are waiting for approval.')));
  mount('#ap-grants', a.grants.length ? h('table', {}, h('tr', {}, h('th', {}, 'Request'), h('th', {}, 'Client'), h('th', {}, 'Tool'), h('th', {}, 'Status'), h('th', {}, 'Uses left'), h('th', {}, 'Expires'), h('th', {}, 'Approved by')),
    a.grants.slice().reverse().map((g) => h('tr', {}, h('td', { class: 'mono' }, g.requestId), h('td', {}, g.clientId), h('td', { class: 'mono' }, `${g.server}/${g.tool}`), h('td', {}, pill(g.status), g.invalidReason ? h('div', { class: 'muted small' }, g.invalidReason) : null), h('td', {}, `${g.usesLeft}/${g.uses}`), h('td', {}, time(g.expiresAt)), h('td', {}, g.approvedBy)))) : empty('No grants yet.'));
  mount('#ap-recent', a.recent.length ? h('table', {}, h('tr', {}, h('th', {}, 'Request'), h('th', {}, 'Client'), h('th', {}, 'Tool'), h('th', {}, 'Result'), h('th', {}, 'By'), h('th', {}, 'Note')),
    a.recent.map((r) => h('tr', {}, h('td', { class: 'mono' }, r.id), h('td', {}, r.clientId), h('td', { class: 'mono' }, `${r.server}/${r.tool}`), h('td', {}, pill(r.status)), h('td', {}, r.decidedBy || ''), h('td', { class: 'muted' }, r.note || '')))) : empty('Nothing resolved yet.'));
}

function approvalCard(r) {
  const note = h('input', { type: 'text', placeholder: 'Note for the audit log (optional)', maxlength: 500 });
  const cd = h('span', { class: 'countdown' });
  const tick = () => { const s = Math.max(0, Math.round((new Date(r.expiresAt) - Date.now()) / 1000)); cd.textContent = `expires in ${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`; if (s > 0 && cd.isConnected !== false) setTimeout(tick, 1000); };
  tick();
  const decide = (approve) => async (e) => {
    e.target.disabled = true;
    try {
      await api(`/api/approvals/${r.id}`, { approve, binding: r.binding, note: note.value || undefined });
      toast(approve ? `Approved ${r.server}/${r.tool}` : `Denied ${r.server}/${r.tool}`, approve ? 'ok' : '');
    } catch (err) { toast(err.message, 'bad'); }
    loadApprovals();
  };
  return h('div', { class: 'card approval' },
    h('div', { class: 'head' }, h('span', { class: 'tool mono' }, `${r.server} / ${r.tool}`), h('span', {}, pill('pending'), ' ', cd)),
    h('dl', { class: 'kv' },
      h('dt', {}, 'Client'), h('dd', {}, h('strong', {}, r.clientId), r.waiting ? h('span', { class: 'muted' }, ` · ${r.waiting} call(s) waiting`) : h('span', { class: 'muted' }, ' · the agent stopped waiting; it can retry after approval')),
      h('dt', {}, 'Why'), h('dd', {}, r.reason),
      h('dt', {}, 'Rule'), h('dd', {}, r.ruleId || 'policy default'),
      h('dt', {}, 'Grant'), h('dd', {}, `${r.uses} use(s), valid ${Math.round(r.grantTtlSeconds / 60)} min after approval`),
      h('dt', {}, 'Bound to'), h('dd', { class: 'fp' }, `request ${short(r.binding)} · policy ${short(r.policyVersion)} · tool ${short(r.toolFingerprint)}`)),
    h('div', { class: 'muted small' }, 'Arguments (exactly as they will be sent; secrets redacted for display)'), json(r.args),
    h('div', { class: 'actions' }, h('button', { class: 'btn ok', onclick: decide(true) }, 'Approve this call'), h('button', { class: 'btn bad', onclick: decide(false) }, 'Deny'), note));
}

// ---------------------------------------------------------------- tools + changes

async function loadTools() {
  const [{ tools }, o] = await Promise.all([api('/api/tools'), api('/api/overview')]);
  state.tools = tools;
  mount('#tools-upstreams', o.upstreams.map((u) => h('div', { class: 'card upstream-card' },
    h('div', { class: 'name' }, h('span', {}, u.server, u.profile !== 'default' ? h('span', { class: 'muted small' }, ` · ${u.profile}`) : ''), pill(u.status)),
    h('div', { class: 'muted small' }, `${u.transport} · ${u.serverInfo ? `${u.serverInfo.name} ${u.serverInfo.version}` : 'not connected'} · protocol ${u.protocolVersion || '—'}`),
    h('div', { class: 'small' }, `${u.toolCount} tools · listed ${time(u.toolsAt)}`),
    u.lastError && u.status !== 'ready' ? h('div', { class: 'error-text small' }, u.lastError) : null)));
  renderTools();
}
$('#tools-q').addEventListener('input', renderTools);
function renderTools() {
  const q = $('#tools-q').value.toLowerCase();
  const rows = state.tools.filter((t) => !q || `${t.server} ${t.tool} ${t.description}`.toLowerCase().includes(q));
  mount('#tools-list', rows.length ? h('div', { class: 'card' }, h('table', {}, h('tr', {}, h('th', {}, 'Exposed as'), h('th', {}, 'Description (from the server, untrusted)'), h('th', {}, 'State'), h('th', {}, 'Fingerprint'), h('th', {}, '')),
    rows.map((t) => h('tr', {},
      h('td', { class: 'mono' }, t.exposedAs, t.annotations?.destructiveHint ? h('div', { class: 'muted small' }, 'declares destructive') : t.annotations?.readOnlyHint ? h('div', { class: 'muted small' }, 'declares read-only') : null),
      h('td', { class: 'muted' }, (t.description || '').slice(0, 220)),
      h('td', {}, pill(t.state), t.trustedBy ? h('div', { class: 'muted small' }, `trusted by ${t.trustedBy}`) : null),
      h('td', { class: 'fp' }, short(t.currentFingerprint)),
      h('td', {}, t.state === 'quarantined' ? h('a', { href: '#changes' }, 'Review') : h('button', { class: 'btn small ghost', onclick: () => showDefinition(t) }, 'Definition')))))) : empty('No tools yet.'));
}
async function showDefinition(t) {
  const { definition } = await api(`/api/tools/definition?fingerprint=${encodeURIComponent(t.currentFingerprint)}`);
  mount('#dlg-body', h('h2', {}, `${t.server}/${t.tool}`), h('div', { class: 'fp' }, t.currentFingerprint), json(definition)).closest('dialog').showModal();
}

async function loadChanges() {
  const [{ changes }, { tools }] = await Promise.all([api('/api/tools/changes'), api('/api/tools')]);
  const byTool = new Map(tools.map((t) => [`${t.server}/${t.tool}`, t]));
  mount('#changes-list', changes.length ? changes.map((c) => {
    const t = byTool.get(`${c.server}/${c.tool}`);
    const canTrust = c.status === 'needs-review' && t && t.currentFingerprint === c.after_fp && t.state === 'quarantined';
    return h('div', { class: 'card' },
      h('div', { class: 'card-head' },
        h('span', {}, h('strong', { class: 'mono' }, `${c.server}/${c.tool}`), ' ', pill(c.change), ' ', pill(c.status)),
        h('span', { class: 'muted small' }, dateTime(c.ts), c.reviewed_by ? ` · reviewed by ${c.reviewed_by}` : '')),
      h('div', { class: 'muted my6' }, c.summary),
      c.diff.length ? h('div', { class: 'diff' }, c.diff.slice(0, 30).map((d) => h('div', {},
        h('div', { class: 'path' }, `${d.path}  (${d.change})`),
        'before' in d ? h('div', { class: 'before' }, '− ' + JSON.stringify(d.before, null, 1)) : null,
        'after' in d ? h('div', { class: 'after' }, '+ ' + JSON.stringify(d.after, null, 1)) : null))) : null,
      h('div', { class: 'fp mt8' }, `${short(c.before_fp)} → ${short(c.after_fp)}`),
      canTrust ? h('div', { class: 'actions' },
        h('button', { class: 'btn ok', onclick: async () => {
          try { await api('/api/tools/trust', { server: c.server, tool: c.tool, fingerprint: c.after_fp }); toast('Definition accepted; the tool is available again', 'ok'); loadChanges(); } catch (e) { toast(e.message, 'bad'); }
        } }, 'Accept this definition'),
        h('span', { class: 'muted small' }, 'Until accepted, the tool is hidden from agents and every call to it is denied.')) : null);
  }) : empty('No definition changes recorded yet.'));
}

// ---------------------------------------------------------------- policy

const editor = $('#pol-editor');
editor.addEventListener('input', () => { state.draftDirty = true; $('#pol-status').textContent = 'unsaved edits'; });
editor.addEventListener('keydown', (e) => {
  if (e.key === 'Tab') { e.preventDefault(); const s = editor.selectionStart; editor.setRangeText('  ', s, editor.selectionEnd, 'end'); }
  if ((e.ctrlKey || e.metaKey) && e.key === 's') { e.preventDefault(); savePolicy(); }
});

async function loadPolicy() {
  const p = await api('/api/policy');
  state.policy = p;
  mount('#pol-sub', `File ${p.file} · active version ${short(p.version)} · invalid reloads: ${p.mode}`);
  mount('#pol-error', p.error ? h('div', { class: 'alert bad' }, h('strong', {}, 'The policy file currently on disk was rejected. '), p.mode === 'deny-all' ? 'All calls are denied.' : 'The last valid version below is still in force.', h('ul', {}, p.error.map((e) => h('li', { class: 'mono' }, `${e.path}: ${e.message}`)))) : null);
  if (!state.draftDirty && p.document) editor.value = JSON.stringify(p.document, null, 2);
  renderPolicySummary(p.document);
  const { versions } = await api('/api/policy/versions');
  mount('#pol-versions', h('table', {}, versions.map((v) => h('tr', {}, h('td', { class: 'fp' }, short(v.version), v.version === p.version ? h('strong', {}, '  active') : ''), h('td', { class: 'small' }, dateTime(v.loaded_at)), h('td', { class: 'small muted' }, v.source),
    h('td', {}, h('button', { class: 'btn small ghost', onclick: async () => { const { version } = await api(`/api/policy/version?v=${encodeURIComponent(v.version)}`); editor.value = JSON.stringify(version.document, null, 2); state.draftDirty = true; $('#pol-status').textContent = `loaded ${short(v.version)} into the editor (not applied)`; } }, 'Load'))))));
}
function renderPolicySummary(doc) {
  if (!doc) return mount('#pol-summary', empty('No valid policy loaded.'));
  const count = (e) => doc.rules.filter((r) => r.effect === e).length;
  mount('#pol-summary', h('dl', { class: 'kv' },
    h('dt', {}, 'Name'), h('dd', {}, doc.name), h('dt', {}, 'Default'), h('dd', {}, pill(doc.default || 'deny')),
    h('dt', {}, 'Rules'), h('dd', {}, `${count('deny')} deny · ${count('approve')} approve · ${count('allow')} allow`),
    h('dt', {}, 'Limits'), h('dd', {}, `${(doc.limits || []).length}`),
    h('dt', {}, 'New tools'), h('dd', {}, doc.toolChanges?.onNew || 'trust'), h('dt', {}, 'Changed tools'), h('dd', {}, doc.toolChanges?.onChange || 'quarantine'),
    h('dt', {}, 'Precedence'), h('dd', {}, 'deny > approve > allow > default')));
}
function parseEditor() {
  try { return { doc: JSON.parse(editor.value) }; } catch (e) { return { error: `JSON syntax error: ${e.message}` }; }
}
function showErrors(errors) {
  mount('#pol-errors', errors?.length ? h('ul', { class: 'errlist' }, errors.map((e) => h('li', {}, `${e.path}: ${e.message}`))) : null);
}
$('#pol-validate').addEventListener('click', async () => {
  const { doc, error } = parseEditor();
  if (error) return showErrors([{ path: '$', message: error }]);
  const r = await api('/api/policy/validate', { document: doc });
  showErrors(r.errors);
  $('#pol-status').textContent = r.ok ? `valid · would be version ${short(r.version)}` : `${r.errors.length} error(s)`;
  if (r.ok) renderPolicySummary(doc);
});
$('#pol-save').addEventListener('click', savePolicy);
async function savePolicy() {
  const { doc, error } = parseEditor();
  if (error) return showErrors([{ path: '$', message: error }]);
  if (!confirm('Apply this policy now? Pending approvals and grants from the previous version will be invalidated.')) return;
  const r = await api('/api/policy/save', { document: doc });
  showErrors(r.errors);
  if (r.ok) { state.draftDirty = false; toast(`Policy applied: ${short(r.version)}`, 'ok'); loadPolicy(); } else $('#pol-status').textContent = `${r.errors.length} error(s); nothing was saved`;
}
$('#pol-reset').addEventListener('click', () => { state.draftDirty = false; loadPolicy(); $('#pol-status').textContent = ''; showErrors([]); });

// ---------------------------------------------------------------- simulator

async function loadSimulator() {
  const o = state.overview || await api('/api/overview');
  if (!state.tools.length) state.tools = (await api('/api/tools')).tools;
  const fill = (sel, values) => { const el = $(sel); const cur = el.value; mount(el, values.map((v) => h('option', { value: v }, v))); if (values.includes(cur)) el.value = cur; };
  fill('#sim-client', o.clients);
  fill('#sim-server', o.servers);
  const tools = () => fill('#sim-tool', state.tools.filter((t) => t.server === $('#sim-server').value).map((t) => t.tool));
  $('#sim-server').onchange = tools;
  tools();
}
$('#sim-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  let args;
  try { args = JSON.parse($('#sim-args').value || '{}'); } catch (err) { return mount('#sim-result', h('div', { class: 'alert bad' }, `Arguments are not valid JSON: ${err.message}`)); }
  const body = { clientId: $('#sim-client').value, server: $('#sim-server').value, tool: $('#sim-tool').value, args };
  if ($('#sim-draft').checked) { const p = parseEditor(); if (p.error) return mount('#sim-result', h('div', { class: 'alert bad' }, p.error)); body.document = p.doc; }
  const r = await api('/api/simulate', body);
  if (r.errors) return mount('#sim-result', h('div', { class: 'alert bad' }, 'The draft policy is invalid:', h('ul', {}, r.errors.map((x) => h('li', { class: 'mono' }, `${x.path}: ${x.message}`)))));
  const label = { allow: 'Allowed', deny: 'Denied', approve: 'Needs human approval' }[r.decision] || r.decision;
  mount('#sim-result', h('div', { class: 'card' },
    h('div', { class: `verdict ${r.decision}` }, label), h('div', { class: 'muted' }, r.reason, r.ruleId ? ` · rule ${r.ruleId}` : ''),
    h('div', { class: 'mt12' }, r.stages.map((s) => h('div', { class: `stage ${s.ok ? 'ok' : 'fail'}` },
      h('span', { class: 'ic' }, s.ok ? '✓' : '✕'), h('strong', {}, s.stage),
      h('div', {}, s.detail, s.precedence ? h('div', { class: 'muted small' }, `precedence: ${s.precedence}`) : null,
        s.trace ? h('div', { class: 'trace' }, s.trace.map((t) => h('div', {}, h('span', { class: t.matched ? 'm' : 'muted' }, t.matched ? 'MATCH ' : 'skip  '), h('span', { class: 'mono' }, `${t.effect} ${t.rule}`), h('span', { class: 'muted' }, ` — ${t.why}`)))) : null)))),
    h('div', { class: 'muted small mt8' }, `Evaluated against policy ${short(r.policyVersion)}${body.document ? ' (unsaved draft)' : ''}.`)));
});

// ---------------------------------------------------------------- audit

function auditQuery(extra = {}) {
  const q = new URLSearchParams();
  const v = (id) => $(id).value;
  if (v('#au-q')) q.set('q', v('#au-q'));
  if (v('#au-kind')) q.set('kind', v('#au-kind'));
  if (v('#au-client')) q.set('client', v('#au-client'));
  if (v('#au-decision')) q.set('decision', v('#au-decision'));
  if (v('#au-since')) q.set('since', new Date(v('#au-since')).toISOString());
  if (v('#au-until')) q.set('until', new Date(v('#au-until')).toISOString());
  for (const [k, x] of Object.entries(extra)) q.set(k, x);
  return q;
}
async function searchAudit() {
  const o = state.overview || await api('/api/overview');
  const sel = $('#au-client');
  if (sel.options.length <= 1) o.clients.forEach((c) => sel.append(h('option', { value: c }, c)));
  const { records } = await api('/api/audit?' + auditQuery({ limit: 300 }));
  mount('#au-results', records.length ? h('div', { class: 'card' }, h('div', { class: 'muted small mb8' }, `${records.length} record(s), newest first${records.length === 300 ? ' (first 300; narrow the search or export)' : ''}`),
    h('table', {}, h('tr', {}, h('th', {}, '#'), h('th', {}, 'Time'), h('th', {}, 'Kind'), h('th', {}, 'Client'), h('th', {}, 'Tool'), h('th', {}, 'Result'), h('th', {}, 'Reason')),
      records.map((r) => h('tr', { class: r.call_id ? 'click' : '', onclick: () => showCall(r.call_id) }, h('td', { class: 'mono muted' }, r.seq), h('td', { class: 'mono' }, dateTime(r.ts)), h('td', {}, r.kind), h('td', { class: 'nw' }, r.client_id || ''), h('td', { class: 'mono' }, r.server ? `${r.server}/${r.tool || ''}` : ''), h('td', {}, r.decision || r.outcome ? pill(r.decision || r.outcome) : ''), h('td', { class: 'muted' }, (r.reason || '').slice(0, 200)))))) : empty('No matching records.'));
}
$('#audit-form').addEventListener('submit', (e) => { e.preventDefault(); searchAudit().catch((err) => toast(err.message, 'bad')); });
$('#au-verify').addEventListener('click', async () => {
  const v = await api('/api/audit/verify');
  mount('#au-verify-result', h('div', { class: `alert ${v.ok ? 'ok' : 'bad'}` }, v.ok
    ? [h('strong', {}, `Chain verified: ${v.count} records. `), `Head ${v.head.slice(0, 16)}… ${v.keyed ? '(HMAC-keyed). ' : '(unkeyed). '}`, 'Copy the head hash somewhere the gateway administrator cannot change to anchor it.']
    : [h('strong', {}, `Chain broken at record ${v.firstBadSeq}: `), v.problem]));
});
document.querySelectorAll('[data-export]').forEach((b) => b.addEventListener('click', async () => {
  const fmt = b.dataset.export;
  const res = await fetch('/api/report?' + auditQuery({ format: fmt }), { headers: { authorization: `Bearer ${state.token}` } });
  if (!res.ok) return toast(`Export failed: HTTP ${res.status}`, 'bad');
  const url = URL.createObjectURL(await res.blob());
  const a = h('a', { href: url, download: `toolmarshal-report.${fmt}` });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}));

// ---------------------------------------------------------------- boot

if (state.token) start().catch(() => logout()); else logout();
