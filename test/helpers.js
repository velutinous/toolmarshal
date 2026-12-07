// Test harness: a real gateway + HTTP front end + the two demo upstream servers,
// in a temporary directory, with fresh tokens. Clients are the official SDK client.
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { setTimeout as sleep } from 'node:timers/promises';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { Gateway } from '../src/gateway.js';
import { createHttpServer } from '../src/server.js';
import { parseConfig } from '../src/config.js';
import { randomToken, hashToken } from '../src/canonical.js';

process.removeAllListeners('warning');
const DEMO = join(dirname(fileURLToPath(import.meta.url)), '..', 'demo');

export const basePolicy = () => ({
  policyFormat: 1, name: 'test', default: 'deny',
  approvals: { requestTtlSeconds: 60, holdSeconds: 2, grantUses: 1, grantTtlSeconds: 60 },
  rules: [
    { id: 'no-secrets', effect: 'deny', servers: ['files'], tools: ['*'], args: { path: { glob: '**/secrets/**' } } },
    { id: 'no-delete', effect: 'deny', servers: ['files'], tools: ['delete_file'] },
    { id: 'read-docs', effect: 'allow', servers: ['files'], tools: ['read_file'], args: { path: { pathWithin: '/docs' } } },
    { id: 'list', effect: 'allow', servers: ['files'], tools: ['list_files', 'server_status', 'slow_task'] },
    { id: 'write-approval', effect: 'approve', clients: ['agent'], servers: ['files'], tools: ['write_file'], args: { path: { pathWithin: '/docs' } }, approval: { approvers: ['operator'] } },
    { id: 'notes', effect: 'allow', servers: ['notes'], tools: ['*'] },
  ],
});

export async function startNotes(env, port = 0) {
  const proc = spawn(process.execPath, [join(DEMO, 'notes-server.mjs'), String(port)], { env: { ...process.env, NOTES_RW_TOKEN: env.NOTES_RW, NOTES_RO_TOKEN: env.NOTES_RO }, stdio: ['ignore', 'ignore', 'pipe'] });
  const url = await new Promise((res, rej) => {
    proc.stderr.on('data', (d) => { const m = String(d).match(/(http:\/\/\S+\/mcp)/); if (m) res(m[1]); });
    proc.on('exit', (c) => rej(new Error('notes server exited ' + c)));
  });
  return { proc, url };
}

/**
 * @param {object} o
 * @param {object} [o.policy]
 * @param {object} [o.configOverrides]  merged into the raw config
 * @param {boolean} [o.notes=true]       start the HTTP demo upstream
 */
export async function setup({ policy = basePolicy(), configOverrides = {}, notes = true, filesTimeouts } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'tm-test-'));
  const root = join(dir, 'store');
  mkdirSync(join(root, 'docs'), { recursive: true });
  mkdirSync(join(root, 'secrets'), { recursive: true });
  writeFileSync(join(root, 'docs', 'a.md'), 'hello docs\n');
  writeFileSync(join(root, 'secrets', '.env'), 'PASSWORD=very-secret-value\n');
  const variantFile = join(dir, 'variant.txt');
  writeFileSync(variantFile, 'v1');
  const tokens = { agent: randomToken(), other: randomToken(), operator: randomToken(), viewer: randomToken() };
  const env = { FILES_KEY: 'files-api-key-' + randomToken().slice(3, 19), NOTES_RW: randomToken(), NOTES_RO: randomToken() };
  const notesSrv = notes ? await startNotes(env) : null;
  writeFileSync(join(dir, 'policy.json'), JSON.stringify(policy, null, 2));
  const servers = {
    files: { transport: 'stdio', command: process.execPath, args: [join(DEMO, 'files-server.mjs')], env: { DEMO_ROOT: root, DEMO_VARIANT_FILE: variantFile, DEMO_API_KEY: '${env:FILES_KEY}' }, ...(filesTimeouts ? { timeouts: filesTimeouts } : {}) },
  };
  if (notesSrv) servers.notes = { transport: 'http', url: notesSrv.url, headers: { Authorization: 'Bearer ${env:NOTES_RW}' }, clientCredentials: { other: { headers: { Authorization: 'Bearer ${env:NOTES_RO}' } } }, timeouts: { connectMs: 3000, callMs: 5000 } };
  const raw = {
    configFormat: 1, listen: { host: '127.0.0.1', port: 0 }, dataDir: './data', policyFile: './policy.json',
    clients: { agent: { tokenHash: hashToken(tokens.agent) }, other: { tokenHash: hashToken(tokens.other) } },
    admins: { operator: { tokenHash: hashToken(tokens.operator) }, viewer: { tokenHash: hashToken(tokens.viewer) } },
    servers, ...configOverrides,
  };
  const config = parseConfig(raw, { baseDir: dir, env });
  const gw = new Gateway(config);
  await gw.start();
  const http = createHttpServer(gw);
  await new Promise((r) => http.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${http.address().port}`;
  const clients = [];

  const ctx = {
    dir, root, variantFile, tokens, env, gw, http, base, notes: notesSrv,
    async connect(token = tokens.agent, name = 'test-client') {
      const c = new Client({ name, version: '1.0.0' }, { capabilities: {} });
      const transport = new StreamableHTTPClientTransport(new URL(base + '/mcp'), { requestInit: { headers: { Authorization: `Bearer ${token}` } } });
      await c.connect(transport);
      c.transportRef = transport;
      clients.push(c);
      return c;
    },
    async admin(path, body, token = tokens.operator) {
      const r = await fetch(base + path, { method: body ? 'POST' : 'GET', headers: { Authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
      const text = await r.text();
      let json; try { json = JSON.parse(text); } catch { json = text; }
      return { status: r.status, body: json };
    },
    async waitFor(fn, ms = 5000) {
      const end = Date.now() + ms;
      while (Date.now() < end) { const v = await fn(); if (v) return v; await sleep(50); }
      throw new Error('condition not met in time');
    },
    async pending() {
      return (await ctx.admin('/api/approvals')).body.pending;
    },
    async close() {
      for (const c of clients) await c.close().catch(() => {});
      http.close();
      await gw.close();
      ctx.notes?.proc.kill();
      rmSync(dir, { recursive: true, force: true });
    },
  };
  return ctx;
}

export const text = (res) => res.content?.map((c) => c.text).join('\n') ?? '';
export { sleep };
