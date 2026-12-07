// Static demo backend for GitHub Pages. Loaded before app.js.
//
// There is no ToolMarshal gateway behind this page. This module answers the dashboard's
// /api requests from fixtures.json, which scripts/build-pages.mjs recorded from
// `node demo/run-demo.mjs --serve`. Approving, trusting a tool and saving the policy change
// only this browser tab. The simulator runs the real policy engine (src/policy.js, copied
// to engine/policy.js) in the browser; the stages that need a live gateway (full JSON Schema
// validation of arguments, approval grants, limit counters) are simplified and say so.
import { compilePolicy, evaluate, limitApplies } from './engine/policy.js';

sessionStorage.setItem('tm-token', 'static-demo');
const realFetch = window.fetch.bind(window);
const ready = realFetch(new URL('fixtures.json', import.meta.url)).then((r) => r.json()).then((fx) => {
  // Pending approvals were recorded at build time; give them a fresh expiry so the page is usable.
  for (const p of fx.get['/api/approvals'].pending) p.expiresAt = new Date(Date.now() + 15 * 60_000).toISOString();
  return fx;
});

const json = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const clone = (v) => JSON.parse(JSON.stringify(v));

let liveDoc = null; // policy document after a save in this tab
function currentPolicy(fx, doc = liveDoc || fx.get['/api/policy'].document) {
  const o = fx.get['/api/overview'];
  return compilePolicy(doc, { knownClients: o.clients, knownServers: o.servers });
}

// A deliberately small check of the arguments against the tool's inputSchema: required
// properties, top-level types and additionalProperties:false. The gateway uses Ajv.
function basicArgCheck(schema, args) {
  const errs = [];
  if (typeof args !== 'object' || args === null || Array.isArray(args)) return ['(root) must be object'];
  const props = schema?.properties || {};
  for (const r of schema?.required || []) if (!(r in args)) errs.push(`(root) must have required property '${r}'`);
  for (const [k, v] of Object.entries(args)) {
    const want = props[k]?.type;
    if (!props[k]) { if (schema?.additionalProperties === false) errs.push(`(root) must NOT have additional property '${k}'`); continue; }
    const t = v === null ? 'null' : Array.isArray(v) ? 'array' : typeof v === 'number' ? (Number.isInteger(v) ? 'integer' : 'number') : typeof v;
    const ok = !want || [].concat(want).some((w) => w === t || (w === 'number' && t === 'integer'));
    if (!ok) errs.push(`/${k} must be ${[].concat(want).join(',')}`);
  }
  return errs;
}

function simulate(fx, body) {
  let policy;
  try { policy = currentPolicy(fx, body.document || undefined); } catch (e) {
    if (body.document) return { decision: 'invalid-policy', errors: e.errors || [{ path: '$', message: e.message }] };
    throw e;
  }
  const { clientId, server, tool } = body;
  const args = body.args ?? {};
  const stages = [];
  const out = (decision, stage, reason, extra = {}) => ({ decision, stage, reason, ruleId: null, stages, policyVersion: policy.version, ...extra });
  const o = fx.get['/api/overview'];
  if (!o.clients.includes(clientId)) { stages.push({ stage: 'identity', ok: false, detail: `"${clientId}" is not a configured client` }); return out('deny', 'identity', `unknown client "${clientId}"`); }
  stages.push({ stage: 'identity', ok: true, detail: `authenticated client "${clientId}"` });
  if (!o.servers.includes(server)) { stages.push({ stage: 'tool', ok: false, detail: `unknown server "${server}"` }); return out('deny', 'tool', `unknown server "${server}"`); }
  const t = fx.get['/api/tools'].tools.find((x) => x.server === server && x.tool === tool);
  if (!t || t.state === 'removed') { stages.push({ stage: 'tool', ok: false, detail: `"${tool}" is not currently offered by "${server}"` }); return out('deny', 'tool', `unknown tool "${server}__${tool}"`); }
  const short = (fp) => fp.replace('sha256:', '').slice(0, 12);
  if (t.state !== 'trusted') {
    stages.push({ stage: 'definition', ok: false, detail: `definition ${short(t.currentFingerprint)} differs from the reviewed definition ${short(t.trustedFingerprint || '')}` });
    return out('deny', 'definition', 'the tool definition changed since it was reviewed; an administrator must review the change in the ToolMarshal dashboard');
  }
  stages.push({ stage: 'definition', ok: true, detail: `definition ${short(t.currentFingerprint)} matches the reviewed version` });
  const errs = basicArgCheck(t.inputSchema, args);
  if (errs.length) { stages.push({ stage: 'arguments', ok: false, detail: errs.join('; ') }); return out('deny', 'arguments', `arguments do not match the tool's input schema: ${errs.join('; ')}`); }
  stages.push({ stage: 'arguments', ok: true, detail: 'static demo: basic check only (required fields and types); the gateway validates the full JSON Schema' });
  const ev = evaluate(policy, { clientId, server, tool, args });
  stages.push({ stage: 'policy', ok: ev.effect !== 'deny', detail: `${ev.effect}: ${ev.reason}`, trace: ev.trace, precedence: ev.precedence });
  const limits = policy.limits.filter((l) => limitApplies(l, { clientId, server, tool })).map((l) => l.id);
  if (limits.length) stages.push({ stage: 'limits', ok: true, detail: `applicable limits: ${limits.join(', ')}` });
  if (ev.effect === 'approve') stages.push({ stage: 'approval', ok: false, detail: 'a human approval is required for this exact call (this static page holds no grants)' });
  return out(ev.effect, 'policy', ev.reason, { ruleId: ev.ruleId });
}

function searchAudit(fx, q) {
  let rows = fx.get['/api/audit?limit=1000'].records;
  const eq = { client: 'client_id', server: 'server', tool: 'tool', decision: 'decision', kind: 'kind', outcome: 'outcome', callId: 'call_id' };
  for (const [param, col] of Object.entries(eq)) { const v = q.get(param); if (v) rows = rows.filter((r) => r[col] === v); }
  if (q.get('since')) rows = rows.filter((r) => r.ts >= q.get('since'));
  if (q.get('until')) rows = rows.filter((r) => r.ts <= q.get('until'));
  if (q.get('q')) {
    const needle = q.get('q').toLowerCase();
    rows = rows.filter((r) => [r.reason, r.args, r.detail, r.tool, r.rule_id].map((x) => (typeof x === 'string' ? x : JSON.stringify(x ?? ''))).join(' ').toLowerCase().includes(needle));
  }
  return { records: rows.slice(0, Number(q.get('limit')) || 200) };
}

async function handle(url, init) {
  const fx = await ready;
  const method = (init?.method || 'GET').toUpperCase();
  const body = init?.body ? JSON.parse(init.body) : {};
  const path = url.pathname;
  const q = url.searchParams;
  if (method === 'GET') {
    if (path === '/api/events') {
      // No live stream on a static page: keep the request open until the app aborts it.
      return new Promise((_, reject) => init?.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError'))));
    }
    if (path === '/api/audit') return json(200, searchAudit(fx, q));
    if (path === '/api/tools/definition') return json(200, { definition: fx.definitions[q.get('fingerprint')] || null });
    if (path === '/api/report') {
      const fmt = q.get('format') || 'json';
      const type = { json: 'application/json', csv: 'text/csv', md: 'text/markdown' }[fmt] || 'application/json';
      return new Response(fx.reports[fmt] || fx.reports.json, { status: 200, headers: { 'content-type': type } });
    }
    if (path === '/api/policy' && liveDoc) return json(200, { ...fx.get['/api/policy'], document: liveDoc, version: currentPolicy(fx).version });
    const key = path + (url.search || '');
    if (key in fx.get) return json(200, clone(fx.get[key]));
    if (path in fx.get) return json(200, clone(fx.get[path]));
    return json(404, { error: 'not recorded in this static demo' });
  }
  // POST
  const m = /^\/api\/approvals\/(apr_[A-Za-z0-9_-]+)$/.exec(path);
  if (m) {
    const a = fx.get['/api/approvals'];
    const i = a.pending.findIndex((p) => p.id === m[1]);
    if (i < 0) return json(409, { error: 'request is no longer pending' });
    if (a.pending[i].binding !== body.binding) return json(409, { error: 'binding mismatch: the request changed since you reviewed it' });
    const [r] = a.pending.splice(i, 1);
    const status = body.approve ? 'approved' : 'denied';
    a.recent.unshift({ ...r, status, decidedBy: 'operator', note: body.note || '' });
    if (body.approve) a.grants.push({ requestId: r.id, clientId: r.clientId, server: r.server, tool: r.tool, status: 'active', usesLeft: r.uses, uses: r.uses, expiresAt: new Date(Date.now() + r.grantTtlSeconds * 1000).toISOString(), approvedBy: 'operator' });
    fx.get['/api/overview'].pendingApprovals = a.pending.length;
    return json(200, { ok: true, status });
  }
  if (path === '/api/simulate') return json(200, simulate(fx, body));
  if (path === '/api/policy/validate' || path === '/api/policy/save') {
    try {
      const p = currentPolicy(fx, body.document);
      if (path === '/api/policy/save') liveDoc = body.document;
      return json(200, { ok: true, version: p.version, errors: [] });
    } catch (e) { return json(200, { ok: false, errors: e.errors || [{ path: '$', message: e.message }] }); }
  }
  if (path === '/api/tools/trust') {
    const t = fx.get['/api/tools'].tools.find((x) => x.server === body.server && x.tool === body.tool);
    if (!t) return json(404, { error: 'unknown tool' });
    if (t.currentFingerprint !== body.fingerprint) return json(409, { error: 'the definition changed again since you reviewed it; review the latest diff' });
    Object.assign(t, { trustedFingerprint: t.currentFingerprint, state: 'trusted', trustedBy: 'operator' });
    for (const c of fx.get['/api/tools/changes'].changes) if (c.server === body.server && c.tool === body.tool) Object.assign(c, { status: 'reviewed', reviewed_by: 'operator' });
    const ov = fx.get['/api/overview'].tools;
    ov.quarantined = fx.get['/api/tools'].tools.filter((x) => x.state === 'quarantined').length;
    return json(200, { state: { trusted_fp: t.currentFingerprint } });
  }
  if (path === '/api/upstreams/retry') return json(200, { ok: true });
  return json(404, { error: 'not available in this static demo' });
}

window.fetch = (input, init) => {
  const url = new URL(typeof input === 'string' ? input : input.url, location.href);
  if (url.origin === location.origin && url.pathname.startsWith('/api/')) return handle(url, init);
  return realFetch(input, init);
};

// Banner: say plainly what this page is.
const banner = document.createElement('div');
banner.className = 'static-banner';
const strong = document.createElement('strong');
strong.textContent = 'Static demo. ';
banner.append(strong, 'No gateway runs here: this is the real ToolMarshal dashboard showing data recorded from the project\'s demo. Approvals, tool reviews and policy edits only change this browser tab. The simulator runs the real policy engine in your browser. ');
const link = document.createElement('a');
link.href = '../';
link.textContent = 'About ToolMarshal';
banner.append(link);
const place = () => document.body.prepend(banner);
if (document.body) place(); else document.addEventListener('DOMContentLoaded', place);
ready.then((fx) => {
  const t = document.getElementById('conn-text');
  if (t) t.textContent = `recorded ${fx.recordedAt.slice(0, 10)}`;
});
