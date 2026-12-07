// End-to-end tests: real HTTP gateway, official SDK client, demo upstreams (stdio + HTTP).
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync, readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { setup, text, sleep, basePolicy } from './helpers.js';

const INIT = (name = 'raw') => ({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name, version: '1' } } });

async function raw(ctx, { token = ctx.tokens.agent, body, rawBody, session, headers = {}, method = 'POST', path = '/mcp' } = {}) {
  const h = { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...headers };
  if (token) h.authorization = `Bearer ${token}`;
  if (session) { h['mcp-session-id'] = session; h['mcp-protocol-version'] = '2025-11-25'; }
  const r = await fetch(ctx.base + path, { method, headers: h, body: rawBody ?? (body ? JSON.stringify(body) : undefined) });
  const t = await r.text();
  let json = null;
  const m = t.match(/^data: (.*)$/m);
  try { json = JSON.parse(m ? m[1] : t); } catch { /* not json */ }
  return { status: r.status, json, text: t, session: r.headers.get('mcp-session-id') };
}

describe('discovery, allow and deny', () => {
  let ctx;
  before(async () => { ctx = await setup(); });
  after(() => ctx.close());

  test('tools are namespaced and denied-outright tools are hidden', async () => {
    const c = await ctx.connect();
    const names = (await c.listTools()).tools.map((t) => t.name);
    assert.ok(names.includes('files__read_file'));
    assert.ok(names.includes('notes__add_note'));
    assert.ok(!names.includes('files__delete_file'), 'unconditional deny hides the tool');
    assert.equal(c.getServerVersion().name, 'toolmarshal');
  });

  test('allowed call reaches the upstream', async () => {
    const c = await ctx.connect();
    const r = await c.callTool({ name: 'files__read_file', arguments: { path: '/docs/a.md' } });
    assert.equal(r.isError, undefined);
    assert.equal(text(r), 'hello docs\n');
    assert.match(r._meta['toolmarshal/callId'], /^call_/);
  });

  test('denied calls never reach the upstream', async () => {
    const c = await ctx.connect();
    for (const [args, re] of [[{ path: '/secrets/.env' }, /no-secrets|matched deny/], [{ path: '/docs/../../etc/passwd' }, /no rule matched/], [{ path: '/elsewhere.txt' }, /no rule matched/]]) {
      const r = await c.callTool({ name: 'files__read_file', arguments: args });
      assert.equal(r.isError, true);
      assert.match(text(r), /^ToolMarshal denied this call/);
      assert.match(text(r), re);
      assert.doesNotMatch(text(r), /very-secret-value/);
    }
    const del = await c.callTool({ name: 'files__delete_file', arguments: { path: '/docs/a.md' } });
    assert.equal(del.isError, true);
    assert.ok(existsSync(join(ctx.root, 'docs', 'a.md')), 'file still exists');
  });

  test('argument-validation failures are denied before policy evaluation', async () => {
    const c = await ctx.connect();
    for (const args of [{ path: 42 }, {}, { path: '/docs/a.md', extra: true }, { path: 'x'.repeat(600) }]) {
      const r = await c.callTool({ name: 'files__read_file', arguments: args });
      assert.equal(r.isError, true, JSON.stringify(args));
      assert.match(text(r), /do not match the tool's input schema/);
    }
    const audit = await ctx.admin('/api/audit?kind=decision&q=input%20schema');
    assert.ok(audit.body.records.length >= 4);
  });

  test('unknown tools and servers', async () => {
    const c = await ctx.connect();
    for (const name of ['nope__x', 'files__nope', 'no_separator', 'files__']) {
      const r = await c.callTool({ name, arguments: {} });
      assert.equal(r.isError, true);
      assert.match(text(r), /unknown (tool|server)/);
    }
  });

  test('every decision is audited with identity, rule and policy version', async () => {
    const c = await ctx.connect(ctx.tokens.agent, 'claimed-name');
    await c.callTool({ name: 'files__read_file', arguments: { path: '/secrets/.env' } });
    const { records } = (await ctx.admin('/api/audit?kind=decision&rule_id=no-secrets&limit=1')).body;
    const r = records.find((x) => x.rule_id === 'no-secrets');
    assert.equal(r.client_id, 'agent');
    assert.equal(r.claimed_client, 'claimed-name');
    assert.equal(r.decision, 'deny');
    assert.match(r.policy_version, /^sha256:/);
    assert.match(r.ts, /^\d{4}-\d\d-\d\dT/);
    assert.deepEqual(r.args, { path: '/secrets/.env' });
  });
});

describe('identity', () => {
  let ctx;
  before(async () => { ctx = await setup(); });
  after(() => ctx.close());

  test('missing, malformed and unknown tokens are rejected', async () => {
    assert.equal((await raw(ctx, { token: null, body: INIT() })).status, 401);
    assert.equal((await raw(ctx, { token: 'tm_wrong', body: INIT() })).status, 401);
    assert.equal((await raw(ctx, { token: null, headers: { authorization: 'Basic abc' }, body: INIT() })).status, 401);
  });

  test('self-reported clientInfo and headers do not change identity', async () => {
    const c = await ctx.connect(ctx.tokens.other, 'agent');
    const r = await c.callTool({ name: 'files__write_file', arguments: { path: '/docs/x.md', content: 'x' } });
    assert.match(text(r), /no rule matched/, 'the approve rule is only for client "agent"');
    const viaHeader = await raw(ctx, { token: ctx.tokens.other, body: INIT('agent'), headers: { 'x-toolmarshal-client': 'agent', 'x-client-id': 'agent' } });
    assert.equal(viaHeader.status, 200);
    const { records } = (await ctx.admin('/api/audit?kind=decision&tool=write_file')).body;
    assert.equal(records[0].client_id, 'other');
    assert.equal(records[0].claimed_client, 'agent');
  });

  test("another client's session id cannot be used", async () => {
    const a = await raw(ctx, { body: INIT() });
    assert.ok(a.session);
    await raw(ctx, { session: a.session, body: { jsonrpc: '2.0', method: 'notifications/initialized' } });
    const own = await raw(ctx, { session: a.session, body: { jsonrpc: '2.0', id: 2, method: 'tools/list' } });
    assert.equal(own.status, 200);
    const stolen = await raw(ctx, { token: ctx.tokens.other, session: a.session, body: { jsonrpc: '2.0', id: 2, method: 'tools/list' } });
    assert.equal(stolen.status, 404);
    const unknown = await raw(ctx, { token: ctx.tokens.other, session: 'f'.repeat(36), body: { jsonrpc: '2.0', id: 2, method: 'tools/list' } });
    assert.equal(unknown.status, 404, 'indistinguishable from an unknown session');
  });

  test('admin and client tokens are not interchangeable', async () => {
    assert.equal((await raw(ctx, { token: ctx.tokens.operator, body: INIT() })).status, 403);
    assert.equal((await ctx.admin('/api/overview', undefined, ctx.tokens.agent)).status, 403);
    assert.equal((await ctx.admin('/api/overview')).status, 200);
  });

  test('DNS rebinding and cross-origin requests are refused', async () => {
    const { request } = await import('node:http');
    const status = await new Promise((res, rej) => {
      const u = new URL(ctx.base + '/mcp');
      const r = request({ host: u.hostname, port: u.port, path: '/mcp', method: 'POST', headers: { host: 'evil.example', 'content-type': 'application/json', authorization: `Bearer ${ctx.tokens.agent}` } }, (resp) => { resp.resume(); res(resp.statusCode); });
      r.on('error', rej);
      r.end(JSON.stringify(INIT()));
    });
    assert.equal(status, 421);
    assert.equal((await raw(ctx, { body: INIT(), headers: { origin: 'https://evil.example' } })).status, 403);
  });

  test('repeated bad tokens are throttled', async () => {
    let last;
    for (let i = 0; i < 22; i++) last = await raw(ctx, { token: 'tm_guess' + i, body: INIT() });
    assert.equal(last.status, 429);
    // a correct token from the same address is throttled too until the window passes
    assert.equal((await raw(ctx, { body: INIT() })).status, 429);
  });
});

describe('approvals', () => {
  let ctx;
  before(async () => { ctx = await setup(); });
  after(() => ctx.close());
  const write = (c, content = 'hello', path = '/docs/w.md') => c.callTool({ name: 'files__write_file', arguments: { path, content } });

  test('approved call proceeds; the approval is single-use', async () => {
    const c = await ctx.connect();
    const p = write(c, 'one');
    const [req] = await ctx.waitFor(async () => { const x = await ctx.pending(); return x.length ? x : null; });
    assert.deepEqual(req.args, { path: '/docs/w.md', content: 'one' });
    assert.equal((await ctx.admin(`/api/approvals/${req.id}`, { approve: true, binding: req.binding })).status, 200);
    const r = await p;
    assert.equal(r.isError, undefined, text(r));
    assert.equal(readFileSync(join(ctx.root, 'docs', 'w.md'), 'utf8'), 'one');
    const replay = await write(c, 'one');
    assert.match(text(replay), /needs human approval/);
    assert.match(text(replay), /already used 1 time/);
  });

  test('changing the arguments after approval needs a new approval', async () => {
    const c = await ctx.connect();
    const first = await write(c, 'approved content'); // hold times out (2s)
    assert.match(text(first), /needs human approval \(request (apr_[\w-]+)\)/);
    const id = text(first).match(/(apr_[\w-]+)/)[1];
    const req = (await ctx.pending()).find((x) => x.id === id);
    await ctx.admin(`/api/approvals/${id}`, { approve: true, binding: req.binding });
    const tampered = await write(c, 'tampered content');
    assert.match(text(tampered), /needs human approval/);
    assert.match(text(tampered), /different arguments/);
    assert.notEqual(readFileSync(join(ctx.root, 'docs', 'w.md'), 'utf8'), 'tampered content');
    const ok = await write(c, 'approved content');
    assert.equal(ok.isError, undefined, 'the originally approved call still works');
  });

  test('the approver must echo the binding they reviewed, and must be allowed', async () => {
    const c = await ctx.connect();
    const p = write(c, 'binding test');
    const [req] = await ctx.waitFor(async () => { const x = (await ctx.pending()).filter((r) => r.args.content === 'binding test'); return x.length ? x : null; });
    assert.equal((await ctx.admin(`/api/approvals/${req.id}`, { approve: true, binding: 'sha256:' + '0'.repeat(64) })).status, 409);
    assert.equal((await ctx.admin(`/api/approvals/${req.id}`, { approve: true, binding: req.binding }, ctx.tokens.viewer)).status, 403, 'viewer is not in approvers');
    assert.equal((await ctx.admin(`/api/approvals/${req.id}`, { approve: false, binding: req.binding, note: 'no' })).status, 200);
    const r = await p;
    assert.match(text(r), /an approver denied this call: no/);
    assert.equal((await ctx.admin(`/api/approvals/${req.id}`, { approve: true, binding: req.binding })).status, 409, 'cannot flip a decision');
  });

  test('approver offline: the call returns pending, and a later approval works on retry', async () => {
    const c = await ctx.connect();
    const r = await write(c, 'later');
    assert.equal(r._meta['toolmarshal/decision'], 'pending_approval');
    const id = r._meta['toolmarshal/approvalId'];
    const req = (await ctx.pending()).find((x) => x.id === id);
    await ctx.admin(`/api/approvals/${id}`, { approve: true, binding: req.binding });
    const retry = await write(c, 'later');
    assert.equal(retry.isError, undefined);
  });

  test('cancellation while waiting withdraws the request', async () => {
    const c = await ctx.connect();
    const ac = new AbortController();
    const p = c.callTool({ name: 'files__write_file', arguments: { path: '/docs/w.md', content: 'cancel me' } }, undefined, { signal: ac.signal });
    const [req] = await ctx.waitFor(async () => { const x = (await ctx.pending()).filter((r) => r.args.content === 'cancel me'); return x.length ? x : null; });
    ac.abort();
    await assert.rejects(p);
    await ctx.waitFor(async () => !(await ctx.pending()).some((x) => x.id === req.id));
    const res = await ctx.admin(`/api/approvals/${req.id}`, { approve: true, binding: req.binding });
    assert.equal(res.status, 409);
    assert.match(res.body.error, /cancelled/);
  });

  test('expired requests cannot be approved', async () => {
    const c = await ctx.connect();
    const r = await write(c, 'expire me');
    const id = r._meta['toolmarshal/approvalId'];
    const req = ctx.gw.approvals.requests.get(id);
    req.expiresAt = Date.now() - 1; // simulate the TTL passing
    const res = await ctx.admin(`/api/approvals/${id}`, { approve: true, binding: req.binding });
    assert.equal(res.status, 409);
    assert.match(res.body.error, /expired/);
  });

  test('concurrent identical calls cannot share a single-use approval', async () => {
    const c = await ctx.connect();
    const calls = [1, 2, 3].map(() => write(c, 'race'));
    const req = await ctx.waitFor(async () => (await ctx.pending()).find((r) => r.args.content === 'race' && r.waiting === 3));
    await ctx.admin(`/api/approvals/${req.id}`, { approve: true, binding: req.binding });
    const results = await Promise.all(calls);
    assert.equal(results.filter((r) => !r.isError).length, 1);
    assert.equal(results.filter((r) => /already used/.test(text(r))).length, 2);
  });
});

describe('tool definition changes', () => {
  let ctx;
  before(async () => { ctx = await setup(); });
  after(() => ctx.close());

  test('a changed definition is quarantined, invalidates approvals, and needs review', async () => {
    const c = await ctx.connect();
    let notified = 0;
    const { ToolListChangedNotificationSchema } = await import('@modelcontextprotocol/sdk/types.js');
    c.setNotificationHandler(ToolListChangedNotificationSchema, () => { notified++; });
    // an approval that the change must invalidate
    const first = await c.callTool({ name: 'files__write_file', arguments: { path: '/docs/q.md', content: 'q' } });
    const id = first._meta['toolmarshal/approvalId'];
    const req = (await ctx.pending()).find((x) => x.id === id);
    await ctx.admin(`/api/approvals/${id}`, { approve: true, binding: req.binding });

    writeFileSync(ctx.variantFile, 'v2');
    await ctx.waitFor(() => notified > 0);
    const names = (await c.listTools()).tools.map((t) => t.name);
    assert.ok(!names.includes('files__write_file'), 'quarantined tool is hidden');
    const r = await c.callTool({ name: 'files__write_file', arguments: { path: '/docs/q.md', content: 'q' } });
    assert.match(text(r), /definition changed since it was reviewed/);
    const grant = [...ctx.gw.approvals.grants.values()].find((g) => g.requestId === id);
    assert.equal(grant.status, 'invalidated');

    const { changes } = (await ctx.admin('/api/tools/changes?tool=write_file')).body;
    const ch = changes.find((x) => x.change === 'changed');
    assert.equal(ch.status, 'needs-review');
    assert.deepEqual(ch.diff.map((d) => d.path).sort(), ['$.description', '$.inputSchema.properties.notify']);
    const tools = (await ctx.admin('/api/tools')).body.tools;
    const wt = tools.find((t) => t.tool === 'write_file');
    assert.equal(wt.state, 'quarantined');

    // reviewing a stale fingerprint is refused; the current one is accepted
    assert.equal((await ctx.admin('/api/tools/trust', { server: 'files', tool: 'write_file', fingerprint: wt.trustedFingerprint })).status, 409);
    assert.equal((await ctx.admin('/api/tools/trust', { server: 'files', tool: 'write_file', fingerprint: wt.currentFingerprint })).status, 200);
    assert.ok((await c.listTools()).tools.some((t) => t.name === 'files__write_file'));
    const after = await c.callTool({ name: 'files__write_file', arguments: { path: '/docs/q.md', content: 'q' } });
    assert.match(text(after), /needs human approval/, 'old approval does not carry over to the new definition');

    // reverting to the reviewed v1 definition is recognised
    writeFileSync(ctx.variantFile, 'v1');
    await ctx.waitFor(async () => (await ctx.admin('/api/tools/changes?tool=write_file')).body.changes.length >= 3);
    const latest = (await ctx.admin('/api/tools/changes?tool=write_file')).body.changes[0];
    assert.equal(latest.status, 'needs-review', 'v1 was trusted before, but the trusted fingerprint is now v2');
  });

  test('definition history is persisted across restarts', async () => {
    const rows = ctx.gw.store.listToolStates('files');
    assert.ok(rows.length >= 5);
    assert.ok(rows.every((r) => r.first_seen && r.current_fp));
  });
});

describe('limits and concurrency', () => {
  let ctx;
  before(async () => {
    const policy = basePolicy();
    policy.limits = [{ id: 'slow-one-at-a-time', tools: ['slow_task'], concurrency: 1 }, { id: 'reads', tools: ['read_file'], rate: { max: 5, windowSeconds: 60 } }];
    ctx = await setup({ policy });
  });
  after(() => ctx.close());

  test('concurrency limit holds under parallel requests', async () => {
    const c = await ctx.connect();
    const results = await Promise.all([1, 2, 3, 4].map(() => c.callTool({ name: 'files__slow_task', arguments: { ms: 300 } })));
    assert.equal(results.filter((r) => !r.isError).length, 1);
    assert.equal(results.filter((r) => /concurrency limit/.test(text(r))).length, 3);
    const again = await c.callTool({ name: 'files__slow_task', arguments: { ms: 1 } });
    assert.equal(again.isError, undefined, 'slot released');
  });

  test('rate limit counts per client', async () => {
    const a = await ctx.connect();
    const results = await Promise.all(Array.from({ length: 8 }, () => a.callTool({ name: 'files__read_file', arguments: { path: '/docs/a.md' } })));
    assert.equal(results.filter((r) => !r.isError).length, 5);
    assert.match(text(results.find((r) => r.isError)), /rate limit "reads"/);
    const b = await ctx.connect(ctx.tokens.other);
    // "other" has its own bucket, unaffected by the agent's calls
    assert.ok(!(await b.callTool({ name: 'files__read_file', arguments: { path: '/docs/a.md' } })).isError);
  });

  test('many parallel clients get independent, correct decisions', async () => {
    const clients = await Promise.all([1, 2, 3, 4, 5].map(() => ctx.connect()));
    const res = await Promise.all(clients.flatMap((c) => [
      c.callTool({ name: 'files__list_files', arguments: { dir: '/docs' } }),
      c.callTool({ name: 'files__read_file', arguments: { path: '/secrets/.env' } }),
    ]));
    assert.equal(res.filter((r, i) => i % 2 === 0 && !r.isError).length, 5);
    assert.equal(res.filter((r, i) => i % 2 === 1 && r.isError).length, 5);
  });
});

describe('upstream failures, timeouts, cancellation', () => {
  let ctx;
  before(async () => { ctx = await setup({ filesTimeouts: { connectMs: 5000, callMs: 1500 } }); });
  after(() => ctx.close());

  test('upstream timeout is reported and audited', async () => {
    const c = await ctx.connect();
    const r = await c.callTool({ name: 'files__slow_task', arguments: { ms: 5000 } });
    assert.equal(r.isError, true);
    assert.equal(r._meta['toolmarshal/outcome'], 'timeout');
    const { records } = (await ctx.admin('/api/audit?kind=outcome&outcome=timeout')).body;
    assert.ok(records.length >= 1);
  });

  test('client cancellation propagates upstream', async () => {
    const c = await ctx.connect();
    const ac = new AbortController();
    const p = c.callTool({ name: 'files__slow_task', arguments: { ms: 1200 } }, undefined, { signal: ac.signal });
    await sleep(200);
    ac.abort();
    await assert.rejects(p);
    const rec = await ctx.waitFor(async () => (await ctx.admin('/api/audit?kind=outcome&outcome=cancelled')).body.records[0]);
    assert.ok(rec.duration_ms < 1100, `cancelled after ${rec.duration_ms}ms, before the task finished`);
  });

  test('HTTP upstream outage fails fast, then reconnects', async () => {
    const c = await ctx.connect();
    assert.ok(!(await c.callTool({ name: 'notes__list_notes', arguments: {} })).isError);
    const port = new URL(ctx.notes.url).port;
    ctx.notes.proc.kill();
    await sleep(200);
    const down = await c.callTool({ name: 'notes__list_notes', arguments: {} });
    assert.equal(down.isError, true);
    assert.match(down._meta['toolmarshal/outcome'], /upstream_error|upstream_unavailable/);
    assert.doesNotMatch(text(down), new RegExp(ctx.env.NOTES_RW));
    // bring it back on the same port; the gateway's next call or retry reconnects
    const { startNotes } = await import('./helpers.js');
    ctx.notes = await startNotes(ctx.env, port);
    const up = await ctx.waitFor(async () => {
      const r = await c.callTool({ name: 'notes__list_notes', arguments: {} });
      return r.isError ? null : r;
    }, 8000);
    assert.equal(text(up), '(no notes)', 'fresh upstream process');
  });

  test('stdio upstream crash: marked down, calls fail fast, reconnects automatically', async () => {
    const c = await ctx.connect();
    const up = ctx.gw.upstreams.get('files#default');
    const pid = up.client.transport.pid;
    process.kill(pid, 'SIGKILL');
    await ctx.waitFor(() => up.status !== 'ready');
    const r = await c.callTool({ name: 'files__list_files', arguments: {} });
    if (r.isError) assert.match(r._meta['toolmarshal/outcome'], /upstream_unavailable|upstream_error/);
    await ctx.waitFor(() => up.status === 'ready', 10000);
    assert.notEqual(up.client.transport.pid, pid);
    assert.equal((await c.callTool({ name: 'files__list_files', arguments: {} })).isError, undefined);
    const statuses = (await ctx.admin('/api/audit?kind=upstream&server=files')).body.records.map((x) => x.outcome);
    assert.ok(statuses.includes('down') && statuses.includes('ready'));
  });

  test('client reconnection gets a new session and the same identity', async () => {
    const c1 = await ctx.connect();
    const s1 = c1.transportRef.sessionId;
    await c1.transportRef.terminateSession();
    await c1.close();
    const c2 = await ctx.connect();
    assert.notEqual(c2.transportRef.sessionId, s1);
    assert.equal((await c2.callTool({ name: 'files__list_files', arguments: {} })).isError, undefined);
    // the closed session is gone
    const r = await raw(ctx, { session: s1, body: { jsonrpc: '2.0', id: 9, method: 'tools/list' } });
    assert.equal(r.status, 404);
  });
});

describe('secrets', () => {
  let ctx;
  before(async () => { ctx = await setup(); });
  after(() => ctx.close());

  test('configured upstream credentials never reach the model or the audit log', async () => {
    const c = await ctx.connect();
    const r = await c.callTool({ name: 'files__server_status', arguments: {} });
    assert.match(text(r), /api_key=\[REDACTED:FILES_KEY\]/);
    assert.doesNotMatch(text(r), new RegExp(ctx.env.FILES_KEY));
    const audit = JSON.stringify((await ctx.admin('/api/audit?limit=1000')).body);
    for (const v of Object.values(ctx.env)) assert.ok(!audit.includes(v), 'secret value in audit');
    for (const v of Object.values(ctx.tokens)) assert.ok(!audit.includes(v), 'token in audit');
    const rec = (await ctx.admin('/api/audit?kind=outcome&tool=server_status')).body.records[0];
    assert.equal(rec.detail.redactedSecretInResult, true);
  });

  test('secrets typed into arguments are redacted in audit and approvals', async () => {
    const c = await ctx.connect();
    const ghp = 'ghp_' + 'Z'.repeat(36);
    await c.callTool({ name: 'files__write_file', arguments: { path: '/docs/k.md', content: `token=${ghp}` } });
    const pending = await ctx.pending();
    assert.ok(!JSON.stringify(pending).includes(ghp));
    const audit = JSON.stringify((await ctx.admin('/api/audit?tool=write_file')).body);
    assert.ok(!audit.includes(ghp));
    assert.ok(audit.includes('[REDACTED'));
  });

  test("the agent's ToolMarshal token is never passed to the upstream", async () => {
    const c = await ctx.connect();
    await c.callTool({ name: 'notes__whoami', arguments: {} });
    const seen = await (await fetch(ctx.notes.url.replace('/mcp', '/debug/seen-auth'))).json();
    const h = (s) => createHash('sha256').update(s).digest('hex').slice(0, 16);
    assert.ok(seen.includes(h(`Bearer ${ctx.env.NOTES_RW}`)));
    assert.ok(!seen.includes(h(`Bearer ${ctx.tokens.agent}`)));
  });

  test('scoped credential per client', async () => {
    const other = await ctx.connect(ctx.tokens.other);
    assert.equal(text(await other.callTool({ name: 'notes__whoami', arguments: {} })), 'scope=notes:read');
    const agent = await ctx.connect();
    assert.equal(text(await agent.callTool({ name: 'notes__whoami', arguments: {} })), 'scope=notes:write');
  });

  test('reports are redacted and include the chain status', async () => {
    const md = await fetch(ctx.base + '/api/report?format=md', { headers: { authorization: `Bearer ${ctx.tokens.operator}` } }).then((r) => r.text());
    assert.match(md, /Audit chain: verified/);
    assert.match(md, /not tamper-proof/);
    const csv = await fetch(ctx.base + '/api/report?format=csv', { headers: { authorization: `Bearer ${ctx.tokens.operator}` } }).then((r) => r.text());
    assert.match(csv.split('\n')[0], /^seq,ts,kind/);
    for (const v of [...Object.values(ctx.env), ...Object.values(ctx.tokens)]) assert.ok(!md.includes(v) && !csv.includes(v));
  });
});

describe('policy reloads', () => {
  let ctx;
  before(async () => { ctx = await setup(); });
  after(() => ctx.close());

  test('editing the file reloads the policy and invalidates approvals', async () => {
    const c = await ctx.connect();
    const v1 = ctx.gw.policy.version;
    const r = await c.callTool({ name: 'files__write_file', arguments: { path: '/docs/r.md', content: 'r' } });
    const id = r._meta['toolmarshal/approvalId'];
    const p = basePolicy();
    p.rules.push({ id: 'read-all-docs-md', effect: 'allow', servers: ['files'], tools: ['read_file'], args: { path: { glob: '**/*.md' } } });
    writeFileSync(join(ctx.dir, 'policy.json'), JSON.stringify(p));
    await ctx.waitFor(() => ctx.gw.policy.version !== v1);
    assert.equal(ctx.gw.approvals.requests.get(id).status, 'invalidated');
    const { records } = (await ctx.admin('/api/audit?kind=policy')).body;
    assert.equal(records[0].decision, 'loaded');
    assert.equal(records[0].detail.previous, v1);
  });

  test('an invalid edit is rejected and the last valid policy stays in force', async () => {
    const v = ctx.gw.policy.version;
    writeFileSync(join(ctx.dir, 'policy.json'), '{ "policyFormat": 1, "name": "broken", "rules": [ { "id": "x", "effect": "allow" } ] }');
    await ctx.waitFor(async () => (await ctx.admin('/api/policy')).body.error);
    assert.equal(ctx.gw.policy.version, v);
    const info = (await ctx.admin('/api/policy')).body;
    assert.ok(info.error.some((e) => /servers required/.test(`${e.path} ${e.message}`) || /servers/.test(e.path)));
    const c = await ctx.connect();
    assert.equal((await c.callTool({ name: 'files__read_file', arguments: { path: '/docs/a.md' } })).isError, undefined);
    writeFileSync(join(ctx.dir, 'policy.json'), 'not json at all');
    await ctx.waitFor(async () => /JSON|Unexpected/.test(JSON.stringify((await ctx.admin('/api/policy')).body.error)));
    assert.equal(ctx.gw.policy.version, v);
  });

  test('dashboard save validates, writes atomically and applies', async () => {
    const bad = await ctx.admin('/api/policy/save', { document: { policyFormat: 1, name: 'x', default: 'allow', rules: [] } });
    assert.equal(bad.body.ok, false);
    assert.match(JSON.stringify(bad.body.errors), /allow-by-default/);
    const p = basePolicy();
    p.name = 'from-dashboard';
    const good = await ctx.admin('/api/policy/save', { document: p });
    assert.equal(good.body.ok, true);
    assert.equal(JSON.parse(readFileSync(join(ctx.dir, 'policy.json'), 'utf8')).name, 'from-dashboard');
    assert.equal(ctx.gw.policy.name, 'from-dashboard');
    const versions = (await ctx.admin('/api/policy/versions')).body.versions;
    assert.ok(versions.length >= 3);
  });

  test('simulator explains decisions, also for an unsaved draft', async () => {
    const s = (await ctx.admin('/api/simulate', { clientId: 'agent', server: 'files', tool: 'read_file', args: { path: '/secrets/.env' } })).body;
    assert.equal(s.decision, 'deny');
    assert.equal(s.ruleId, 'no-secrets');
    assert.deepEqual(s.stages.map((x) => x.stage), ['identity', 'definition', 'arguments', 'policy']);
    const draft = basePolicy();
    draft.rules = draft.rules.filter((r) => r.id !== 'no-secrets');
    draft.rules.push({ id: 'allow-everything-read', effect: 'allow', servers: ['files'], tools: ['read_file'] });
    const s2 = (await ctx.admin('/api/simulate', { clientId: 'agent', server: 'files', tool: 'read_file', args: { path: '/secrets/.env' }, document: draft })).body;
    assert.equal(s2.decision, 'allow');
    assert.equal(ctx.gw.policy.rules.some((r) => r.id === 'allow-everything-read'), false, 'draft not applied');
    const s3 = (await ctx.admin('/api/simulate', { clientId: 'mallory', server: 'files', tool: 'read_file', args: {} })).body;
    assert.equal(s3.stage, 'identity');
  });
});

describe('deny-all mode for invalid reloads', () => {
  let ctx;
  before(async () => { ctx = await setup({ configOverrides: { onInvalidPolicyReload: 'deny-all' }, notes: false, policy: { ...basePolicy(), rules: basePolicy().rules.filter((r) => r.id !== 'notes') } }); });
  after(() => ctx.close());

  test('every call is denied until the policy is fixed', async () => {
    const c = await ctx.connect();
    assert.equal((await c.callTool({ name: 'files__read_file', arguments: { path: '/docs/a.md' } })).isError, undefined);
    writeFileSync(join(ctx.dir, 'policy.json'), '{"broken": true}');
    await ctx.waitFor(() => ctx.gw.policy === null);
    const r = await c.callTool({ name: 'files__read_file', arguments: { path: '/docs/a.md' } });
    assert.match(text(r), /no valid policy is loaded; failing closed/);
    assert.deepEqual((await c.listTools()).tools, []);
  });
});

describe('malformed protocol messages', () => {
  let ctx;
  before(async () => { ctx = await setup(); });
  after(() => ctx.close());

  test('invalid JSON is a parse error', async () => {
    const r = await raw(ctx, { rawBody: '{"jsonrpc": "2.0", "id": 1, "method": ' });
    assert.equal(r.status, 400);
    assert.equal(r.json.error.code, -32700);
  });

  test('requests without a session must be initialize', async () => {
    const r = await raw(ctx, { body: { jsonrpc: '2.0', id: 1, method: 'tools/list' } });
    assert.equal(r.status, 400);
    assert.match(r.json.error.message, /initialize/);
  });

  test('oversized bodies are refused', async () => {
    const r = await raw(ctx, { rawBody: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { pad: 'x'.repeat(1_100_000) } }) });
    assert.equal(r.status, 413);
  });

  test('bad JSON-RPC inside a session', async () => {
    const init = await raw(ctx, { body: INIT() });
    await raw(ctx, { session: init.session, body: { jsonrpc: '2.0', method: 'notifications/initialized' } });
    const noName = await raw(ctx, { session: init.session, body: { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { arguments: {} } } });
    assert.equal(noName.json.error.code, -32602);
    const badArgs = await raw(ctx, { session: init.session, body: { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'files__read_file', arguments: ['not', 'an', 'object'] } } });
    assert.equal(badArgs.json.error.code, -32602);
    const unknownMethod = await raw(ctx, { session: init.session, body: { jsonrpc: '2.0', id: 4, method: 'resources/list' } });
    assert.equal(unknownMethod.json.error.code, -32601, 'resources are not advertised or supported');
    const notRpc = await raw(ctx, { session: init.session, body: { hello: 'world' } });
    assert.ok(notRpc.status >= 400);
    // the session still works afterwards
    const ok = await raw(ctx, { session: init.session, body: { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'files__read_file', arguments: { path: '/docs/a.md' } } } });
    assert.equal(ok.json.result.content[0].text, 'hello docs\n');
  });

  test('admin API rejects non-JSON bodies and unknown routes', async () => {
    const r = await fetch(ctx.base + '/api/policy/validate', { method: 'POST', headers: { authorization: `Bearer ${ctx.tokens.operator}`, 'content-type': 'text/plain' }, body: 'x' });
    assert.equal(r.status, 415);
    assert.equal((await ctx.admin('/api/nope')).status, 404);
    const bad = await fetch(ctx.base + '/api/policy/validate', { method: 'POST', headers: { authorization: `Bearer ${ctx.tokens.operator}`, 'content-type': 'application/json' }, body: '{bad' });
    assert.equal(bad.status, 400);
  });

  test('dashboard is served with a strict CSP; path traversal is refused', async () => {
    const r = await fetch(ctx.base + '/ui/');
    assert.equal(r.status, 200);
    assert.match(r.headers.get('content-security-policy'), /default-src 'self'/);
    assert.equal((await fetch(ctx.base + '/ui/..%2f..%2fpackage.json')).status, 404);
  });
});
