// HTTP front end: the MCP endpoint for agents (/mcp), the admin API (/api) and the
// dashboard (/ui). One Node http server, no framework.
//
// Identity: every /mcp and /api request carries a bearer token. Tokens are compared by
// SHA-256 digest against the configured identities. The MCP clientInfo a client sends in
// `initialize` is self-reported, so it is recorded as "claimed" and never used for policy.
import { createServer } from 'node:http';
import { randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { join, extname, normalize } from 'node:path';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { ListToolsRequestSchema, CallToolRequestSchema, isInitializeRequest } from '@modelcontextprotocol/sdk/types.js';
import { hashToken, safeEqualHex } from './canonical.js';
import { ApprovalError } from './approvals.js';
import { buildReport } from './report.js';
import { VERSION } from './version.js';

const UI_DIR = fileURLToPath(new URL('../ui/', import.meta.url));
const MAX_BODY = 1024 * 1024;
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };

export function createHttpServer(gateway, { log = () => {} } = {}) {
  const config = gateway.config;
  const sessions = new Map(); // sessionId -> {transport, server, clientId, lastSeen}
  const authFailures = new Map(); // ip -> {count, resetAt}

  const identities = [
    ...Object.values(config.clients).map((c) => ({ kind: 'client', id: c.id, hash: c.tokenHash.slice(7) })),
    ...Object.values(config.admins).map((a) => ({ kind: 'admin', id: a.id, hash: a.tokenHash.slice(7) })),
  ];

  function authenticate(req) {
    const h = req.headers.authorization;
    if (typeof h !== 'string' || !/^Bearer\s+\S+$/i.test(h)) return null;
    const digest = hashToken(h.replace(/^Bearer\s+/i, '').trim()).slice(7);
    let found = null;
    for (const i of identities) if (safeEqualHex(i.hash, digest)) found = i; // no early exit
    return found;
  }

  function tooManyFailures(ip) {
    const f = authFailures.get(ip);
    return f && f.resetAt > Date.now() && f.count >= 20;
  }
  function noteFailure(ip, path) {
    const now = Date.now();
    const f = authFailures.get(ip);
    if (!f || f.resetAt < now) authFailures.set(ip, { count: 1, resetAt: now + 60_000 });
    else f.count++;
    if (authFailures.size > 10_000) authFailures.clear();
    gateway.emit('auth-failure', { ip, path });
  }

  const port = () => httpServer.address()?.port;
  function hostAllowed(req) {
    const host = req.headers.host;
    if (!host) return false;
    if (config.listen.allowedHosts) return config.listen.allowedHosts.includes(host);
    return [`127.0.0.1:${port()}`, `localhost:${port()}`, `[::1]:${port()}`].includes(host);
  }
  function originAllowed(req) {
    const origin = req.headers.origin;
    if (!origin) return true; // non-browser clients
    try { return new URL(origin).host === req.headers.host; } catch { return false; }
  }

  function send(res, status, body, headers = {}) {
    const data = typeof body === 'string' ? body : JSON.stringify(body);
    res.writeHead(status, { 'content-type': typeof body === 'string' ? 'text/plain; charset=utf-8' : 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', ...headers });
    res.end(data);
  }

  async function readBody(req) {
    const chunks = [];
    let size = 0;
    for await (const c of req) {
      size += c.length;
      if (size > MAX_BODY) throw Object.assign(new Error('request body larger than 1 MiB'), { status: 413 });
      chunks.push(c);
    }
    if (!size) return undefined;
    try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { throw Object.assign(new Error('body is not valid JSON'), { status: 400, parse: true }); }
  }

  // ------------------------------------------------------------------ MCP endpoint

  function newMcpServer(clientId) {
    const server = new Server({ name: 'toolmarshal', version: VERSION }, { capabilities: { tools: { listChanged: true } }, instructions: 'Tools from several upstream servers, exposed as <server>__<tool>. Every call is checked against a policy; some calls need human approval.' });
    server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: gateway.listTools(clientId) }));
    server.setRequestHandler(CallToolRequestSchema, async (req, extra) => gateway.callTool({
      clientId, claimedClient: server.getClientVersion()?.name ? String(server.getClientVersion().name).slice(0, 80) : null,
      name: req.params.name, args: req.params.arguments, signal: extra.signal, sessionId: extra.sessionId,
    }));
    return server;
  }

  async function handleMcp(req, res, who) {
    if (who.kind !== 'client') return send(res, 403, jsonRpcError('admin tokens cannot be used on the MCP endpoint; use a client token'));
    let body;
    if (req.method === 'POST') {
      try { body = await readBody(req); } catch (e) {
        return send(res, e.status || 400, { jsonrpc: '2.0', id: null, error: { code: e.parse ? -32700 : -32600, message: e.message } });
      }
    }
    // The SDK reports malformed tools/call params as an internal error (-32603);
    // answer them as Invalid params (-32602), which is what they are.
    const bad = invalidToolCall(body);
    if (bad) return send(res, 200, { jsonrpc: '2.0', id: bad.id ?? null, error: { code: -32602, message: bad.message } });
    const sid = req.headers['mcp-session-id'];
    if (sid) {
      const s = sessions.get(sid);
      // A session belongs to the client that created it. Using another client's session
      // id is answered exactly like an unknown session, so ids cannot be probed.
      if (!s || s.clientId !== who.id) return send(res, 404, jsonRpcError('session not found', -32001));
      s.lastSeen = Date.now();
      return s.transport.handleRequest(req, res, body);
    }
    if (req.method !== 'POST' || !isInitializeRequest(body)) {
      return send(res, 400, jsonRpcError('no session: send an initialize request first (without Mcp-Session-Id)'));
    }
    const server = newMcpServer(who.id);
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => randomUUID(),
      onsessioninitialized: (id) => {
        sessions.set(id, { transport, server, clientId: who.id, lastSeen: Date.now(), createdAt: new Date().toISOString() });
        log(`session ${id.slice(0, 8)} opened for client ${who.id}`);
      },
    });
    const onTools = () => { server.sendToolListChanged().catch(() => {}); };
    gateway.on('tools-changed', onTools);
    transport.onclose = () => {
      gateway.off('tools-changed', onTools);
      if (transport.sessionId) sessions.delete(transport.sessionId);
    };
    await server.connect(transport);
    await transport.handleRequest(req, res, body);
  }

  // ------------------------------------------------------------------ admin API

  const api = {
    'GET /api/whoami': (who) => ({ id: who.id, kind: who.kind, version: VERSION }),
    'GET /api/overview': () => {
      const since = new Date(Date.now() - 24 * 3600_000).toISOString();
      const counts = Object.fromEntries(gateway.store.auditStats(since).map((r) => [r.decision, r.n]));
      const tools = gateway.catalogue();
      return {
        version: VERSION, startedAt: gateway.startedAt, policy: { ...gateway.policyInfo(), document: undefined },
        upstreams: gateway.upstreamInfo(), sessions: [...sessions.values()].map((s) => ({ clientId: s.clientId, createdAt: s.createdAt, lastSeen: new Date(s.lastSeen).toISOString() })),
        decisions24h: counts, pendingApprovals: gateway.approvals.list().pending.length,
        tools: { total: tools.length, quarantined: tools.filter((t) => t.state === 'quarantined').length, removed: tools.filter((t) => t.state === 'removed').length },
        clients: Object.keys(config.clients), servers: Object.keys(config.servers), auditError: gateway.auditError || null,
        limits: gateway.limiter.snapshot(),
      };
    },
    'GET /api/tools': () => ({ tools: gateway.catalogue() }),
    'GET /api/tools/changes': (_w, q) => ({ changes: gateway.store.listToolChanges({ server: q.get('server') || undefined, tool: q.get('tool') || undefined }) }),
    'GET /api/tools/definition': (_w, q) => ({ definition: gateway.store.getDefinition(q.get('fingerprint') || '') }),
    'POST /api/tools/trust': (who, _q, b) => ({ state: gateway.trustTool(str(b.server), str(b.tool), str(b.fingerprint), who.id) }),
    'POST /api/upstreams/retry': (_w, _q, b) => { gateway.upstreams.get(str(b.key))?.retryNow(); return { ok: true }; },
    'GET /api/policy': () => gateway.policyInfo(),
    'GET /api/policy/versions': () => ({ versions: gateway.store.listPolicyVersions() }),
    'GET /api/policy/version': (_w, q) => ({ version: gateway.store.getPolicyVersion(q.get('v') || '') }),
    'POST /api/policy/validate': (_w, _q, b) => gateway.validatePolicyDoc(b.document),
    'POST /api/policy/save': (who, _q, b) => gateway.savePolicy(b.document, who.id),
    'POST /api/simulate': (_w, _q, b) => gateway.simulate({ clientId: str(b.clientId), server: str(b.server), tool: str(b.tool), args: b.args ?? {} }, b.document),
    'GET /api/approvals': () => gateway.approvals.list(),
    'GET /api/decisions': () => ({ decisions: gateway.recent.slice(-100).reverse() }),
    'GET /api/audit': (_w, q) => ({ records: gateway.store.searchAudit(Object.fromEntries(q)) }),
    'GET /api/audit/verify': () => gateway.store.verifyAudit(),
  };

  async function handleApi(req, res, who, url) {
    if (who.kind !== 'admin') return send(res, 403, { error: 'this endpoint needs an admin token' });
    const q = url.searchParams;
    if (req.method === 'GET' && url.pathname === '/api/events') return streamEvents(req, res);
    if (req.method === 'GET' && url.pathname === '/api/report') {
      const fmt = q.get('format') || 'json';
      const report = buildReport(gateway, Object.fromEntries(q));
      if (fmt === 'csv') return send(res, 200, report.csv, { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': 'attachment; filename="toolmarshal-report.csv"' });
      if (fmt === 'md') return send(res, 200, report.markdown, { 'content-type': 'text/markdown; charset=utf-8', 'content-disposition': 'attachment; filename="toolmarshal-report.md"' });
      return send(res, 200, report.json, { 'content-disposition': 'attachment; filename="toolmarshal-report.json"' });
    }
    const m = url.pathname.match(/^\/api\/approvals\/(apr_[A-Za-z0-9_-]+)$/);
    let handler = api[`${req.method} ${url.pathname}`];
    let body = {};
    if (req.method === 'POST') {
      if (!String(req.headers['content-type'] || '').startsWith('application/json')) return send(res, 415, { error: 'content-type must be application/json' });
      body = (await readBody(req)) || {};
      if (typeof body !== 'object' || Array.isArray(body)) return send(res, 400, { error: 'body must be a JSON object' });
    }
    if (m && req.method === 'POST') {
      handler = () => gateway.decideApproval(m[1], { approve: body.approve === true, approver: who.id, binding: str(body.binding), note: body.note });
    }
    if (!handler) return send(res, 404, { error: 'not found' });
    try {
      send(res, 200, await handler(who, q, body));
    } catch (e) {
      if (e instanceof ApprovalError) return send(res, { not_found: 404, not_pending: 409, binding_mismatch: 409, not_allowed: 403 }[e.code] || 400, { error: e.message, code: e.code });
      throw e;
    }
  }

  function streamEvents(req, res) {
    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store', connection: 'keep-alive', 'x-accel-buffering': 'no' });
    const sendEv = (type, data) => res.write(`event: ${type}\ndata: ${JSON.stringify(data)}\n\n`);
    const handlers = {
      decision: (r) => sendEv('decision', r), outcome: (r) => sendEv('outcome', r), approval: (r) => sendEv('approval', r),
      upstream: (u) => sendEv('upstream', u), 'tool-change': (c) => sendEv('tool-change', { ...c, diff: undefined }), policy: (p) => sendEv('policy', { ...p, document: undefined }),
    };
    for (const [k, fn] of Object.entries(handlers)) gateway.on(k, fn);
    const ping = setInterval(() => res.write(': ping\n\n'), 15000);
    sendEv('hello', { at: new Date().toISOString() });
    req.on('close', () => {
      clearInterval(ping);
      for (const [k, fn] of Object.entries(handlers)) gateway.off(k, fn);
    });
  }

  // ------------------------------------------------------------------ static UI

  async function serveUi(res, pathname) {
    let rel = pathname.replace(/^\/ui\/?/, '') || 'index.html';
    rel = normalize(rel).replace(/^(\.\.[/\\])+/, '');
    if (rel.includes('..')) return send(res, 404, 'not found');
    try {
      const data = await readFile(join(UI_DIR, rel));
      res.writeHead(200, {
        'content-type': MIME[extname(rel)] || 'application/octet-stream',
        'content-security-policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'x-frame-options': 'DENY', 'cache-control': 'no-cache',
      });
      res.end(data);
    } catch { send(res, 404, 'not found'); }
  }

  // ------------------------------------------------------------------ dispatch

  const httpServer = createServer(async (req, res) => {
    const ip = req.socket.remoteAddress || '?';
    try {
      if (!hostAllowed(req)) return send(res, 421, 'host not allowed (DNS-rebinding protection); add it to listen.allowedHosts');
      const url = new URL(req.url, 'http://local');
      if (url.pathname === '/healthz') return send(res, 200, { ok: true, policy: !!gateway.policy });
      if (url.pathname === '/' || url.pathname === '/ui') { res.writeHead(302, { location: '/ui/' }); return res.end(); }
      if (url.pathname.startsWith('/ui/')) return serveUi(res, url.pathname);
      const isMcp = url.pathname === '/mcp';
      const isApi = url.pathname.startsWith('/api/');
      if (!isMcp && !isApi) return send(res, 404, 'not found');
      if (!originAllowed(req)) return send(res, 403, { error: 'cross-origin requests are not allowed' });
      if (tooManyFailures(ip)) return send(res, 429, { error: 'too many failed authentication attempts; wait a minute' });
      const who = authenticate(req);
      if (!who) {
        noteFailure(ip, url.pathname);
        return send(res, 401, isMcp ? jsonRpcError('missing or invalid bearer token') : { error: 'missing or invalid bearer token' }, { 'www-authenticate': 'Bearer realm="toolmarshal"' });
      }
      if (isMcp) return await handleMcp(req, res, who);
      return await handleApi(req, res, who, url);
    } catch (e) {
      log(`error: ${e.stack || e}`);
      if (!res.headersSent) send(res, e.status || 500, { error: e.status ? e.message : 'internal error (see gateway log)' });
      else res.end();
    }
  });

  // Close idle MCP sessions after 30 minutes.
  const sweeper = setInterval(() => {
    for (const [id, s] of sessions) if (Date.now() - s.lastSeen > 30 * 60_000) { s.transport.close().catch(() => {}); sessions.delete(id); }
  }, 60_000);
  sweeper.unref();

  const closeAll = httpServer.close.bind(httpServer);
  httpServer.close = (cb) => {
    clearInterval(sweeper);
    for (const s of sessions.values()) s.transport.close().catch(() => {});
    sessions.clear();
    httpServer.closeAllConnections?.();
    return closeAll(cb);
  };
  httpServer.sessions = sessions;
  return httpServer;
}

function invalidToolCall(body) {
  const msgs = Array.isArray(body) ? body : [body];
  for (const m of msgs) {
    if (!m || typeof m !== 'object' || m.method !== 'tools/call' || m.id === undefined) continue;
    const p = m.params;
    if (!p || typeof p !== 'object' || Array.isArray(p)) return { id: m.id, message: 'tools/call: params must be an object' };
    if (typeof p.name !== 'string' || !p.name) return { id: m.id, message: 'tools/call: params.name must be a non-empty string' };
    if (p.arguments !== undefined && (p.arguments === null || typeof p.arguments !== 'object' || Array.isArray(p.arguments))) {
      return { id: m.id, message: 'tools/call: params.arguments must be an object' };
    }
  }
  return null;
}

function jsonRpcError(message, code = -32600) {
  return { jsonrpc: '2.0', id: null, error: { code, message } };
}

function str(v) { return typeof v === 'string' ? v : ''; }
