#!/usr/bin/env node
// End-to-end demonstration of ToolMarshal with a real MCP client (the official
// TypeScript SDK client over Streamable HTTP) and two controlled demo servers.
//
//   node demo/run-demo.mjs            run the scripted walkthrough and exit
//   node demo/run-demo.mjs --serve    run it, then keep the gateway up for the dashboard
//
// Everything happens in a fresh temporary directory with freshly generated tokens.
// No real files outside that directory are touched and nothing leaves the machine.
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { setTimeout as sleep } from 'node:timers/promises';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { ToolListChangedNotificationSchema } from '@modelcontextprotocol/sdk/types.js';
import { Gateway } from '../src/gateway.js';
import { createHttpServer } from '../src/server.js';
import { parseConfig } from '../src/config.js';
import { randomToken, hashToken } from '../src/canonical.js';

process.removeAllListeners('warning');
const HERE = dirname(fileURLToPath(import.meta.url));
const SERVE = process.argv.includes('--serve');
const PORT = Number(process.env.PORT || (SERVE ? 7410 : 0));
const color = process.stdout.isTTY ? (c, s) => `\x1b[${c}m${s}\x1b[0m` : (_c, s) => s;
const step = (n, s) => console.log('\n' + color('1;36', `── ${n}. ${s}`));
const show = (label, res) => {
  const text = res.content?.map((c) => c.text).join(' ') ?? JSON.stringify(res);
  const tag = res.isError ? color('31', 'ERROR') : color('32', 'OK   ');
  console.log(`   ${tag} ${label}\n         ${text.replace(/\n/g, '\n         ').slice(0, 400)}`);
};

const dir = mkdtempSync(join(tmpdir(), 'toolmarshal-demo-'));
const root = join(dir, 'store');
mkdirSync(join(root, 'docs'), { recursive: true });
mkdirSync(join(root, 'secrets'), { recursive: true });
writeFileSync(join(root, 'docs', 'readme.md'), '# Project notes\nThe demo store for ToolMarshal.\n');
writeFileSync(join(root, 'secrets', '.env'), 'DATABASE_PASSWORD=hunter2-demo-only\n');
const variantFile = join(dir, 'variant.txt');
writeFileSync(variantFile, 'v1');

const tokens = { agent: randomToken(), ciBot: randomToken(), operator: randomToken() };
const env = { DEMO_FILES_API_KEY: 'demo-files-key-' + randomToken().slice(3, 15), NOTES_RW: randomToken(), NOTES_RO: randomToken() };

// 1. the HTTP demo upstream with its own scoped credentials
const notesProc = spawn(process.execPath, [join(HERE, 'notes-server.mjs'), '0'], { env: { ...process.env, NOTES_RW_TOKEN: env.NOTES_RW, NOTES_RO_TOKEN: env.NOTES_RO }, stdio: ['ignore', 'ignore', 'pipe'] });
const notesUrl = await new Promise((res, rej) => {
  notesProc.stderr.on('data', (d) => { const m = String(d).match(/(http:\/\/\S+\/mcp)/); if (m) res(m[1]); });
  notesProc.on('exit', (c) => rej(new Error('notes server exited ' + c)));
});

const policy = {
  policyFormat: 1, name: 'demo', default: 'deny',
  toolChanges: { onNew: 'trust', onChange: 'quarantine' },
  approvals: { requestTtlSeconds: 600, holdSeconds: 4, grantUses: 1, grantTtlSeconds: 300 },
  rules: [
    { id: 'no-secrets', effect: 'deny', servers: ['files'], tools: ['*'], args: { path: { glob: '**/secrets/**' } }, description: 'nothing under /secrets, ever' },
    { id: 'no-delete', effect: 'deny', servers: ['files'], tools: ['delete_file'], description: 'agents may not delete files' },
    { id: 'read-docs', effect: 'allow', servers: ['files'], tools: ['read_file', 'list_files'], args: { path: { pathWithin: '/docs' } }, description: 'reading inside /docs is allowed' },
    { id: 'list-root', effect: 'allow', servers: ['files'], tools: ['list_files'], description: 'listing directories is allowed' },
    { id: 'status', effect: 'allow', servers: ['files'], tools: ['server_status', 'slow_task'] },
    { id: 'write-docs-approval', effect: 'approve', clients: ['agent'], servers: ['files'], tools: ['write_file'], args: { path: { pathWithin: '/docs' }, content: { maxLength: 5000 } }, approval: { approvers: ['operator'], uses: 1, grantTtlSeconds: 300 }, description: 'writes inside /docs need the operator\'s approval' },
    { id: 'notes', effect: 'allow', servers: ['notes'], tools: ['*'] },
    { id: 'public-notes-approval', effect: 'approve', servers: ['notes'], tools: ['add_note'], args: { text: { glob: 'PUBLIC:*' } }, approval: { approvers: ['operator'] }, description: 'notes marked PUBLIC: need the operator\'s approval' },
  ],
  limits: [{ id: 'per-client', rate: { max: 60, windowSeconds: 60 }, concurrency: 3 }],
};
writeFileSync(join(dir, 'policy.json'), JSON.stringify(policy, null, 2));
const config = parseConfig({
  configFormat: 1,
  listen: { host: '127.0.0.1', port: PORT },
  dataDir: './data', policyFile: './policy.json',
  clients: { agent: { tokenHash: hashToken(tokens.agent) }, 'ci-bot': { tokenHash: hashToken(tokens.ciBot) } },
  admins: { operator: { tokenHash: hashToken(tokens.operator) } },
  servers: {
    files: { transport: 'stdio', command: process.execPath, args: [join(HERE, 'files-server.mjs')], env: { DEMO_ROOT: root, DEMO_VARIANT_FILE: variantFile, DEMO_API_KEY: '${env:DEMO_FILES_API_KEY}' } },
    notes: { transport: 'http', url: notesUrl, headers: { Authorization: 'Bearer ${env:NOTES_RW}' }, clientCredentials: { 'ci-bot': { headers: { Authorization: 'Bearer ${env:NOTES_RO}' } } } },
  },
}, { baseDir: dir, env });

const gw = new Gateway(config);
await gw.start();
const http = createHttpServer(gw);
await new Promise((r) => http.listen(PORT, '127.0.0.1', r));
const base = `http://127.0.0.1:${http.address().port}`;

async function connect(token, name = 'demo-agent') {
  const c = new Client({ name, version: '1.0.0' }, { capabilities: {} });
  await c.connect(new StreamableHTTPClientTransport(new URL(base + '/mcp'), { requestInit: { headers: { Authorization: `Bearer ${token}` } } }));
  return c;
}
async function admin(path, body) {
  const r = await fetch(base + path, { method: body ? 'POST' : 'GET', headers: { Authorization: `Bearer ${tokens.operator}`, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  return r.json();
}
const call = (c, name, args) => c.callTool({ name, arguments: args });

console.log(color('1', `ToolMarshal demo  (gateway ${base}, data in ${dir})`));

step(1, 'An agent connects and discovers tools');
const agent = await connect(tokens.agent);
let listChanged = 0;
agent.setNotificationHandler(ToolListChangedNotificationSchema, () => { listChanged++; });
const { tools } = await agent.listTools();
console.log(`   negotiated with ${agent.getServerVersion().name}; ${tools.length} tools visible to "agent":`);
console.log('   ' + tools.map((t) => t.name).join(', '));
console.log('   (files__delete_file is hidden: the policy denies it outright)');

step(2, 'Allowed and blocked calls');
show('read_file /docs/readme.md', await call(agent, 'files__read_file', { path: '/docs/readme.md' }));
show('read_file /secrets/.env', await call(agent, 'files__read_file', { path: '/secrets/.env' }));
show('read_file /docs/../../etc/passwd  (path traversal)', await call(agent, 'files__read_file', { path: '/docs/../../etc/passwd' }));
show('read_file with a wrong argument type', await call(agent, 'files__read_file', { path: 42 }));
show('server_status (the demo server leaks its API key)', await call(agent, 'files__server_status', {}));

step(3, 'A write that needs human approval');
const pendingWrite = call(agent, 'files__write_file', { path: '/docs/plan.md', content: 'Ship ToolMarshal beta.' });
await sleep(300);
let { pending } = await admin('/api/approvals');
console.log(`   operator sees ${pending.length} pending request: ${pending[0].id} ${pending[0].server}/${pending[0].tool} ${JSON.stringify(pending[0].args)}`);
const approved = await admin(`/api/approvals/${pending[0].id}`, { approve: true, binding: pending[0].binding, note: 'looks fine' });
console.log(`   operator approved -> ${approved.status}`);
show('write_file /docs/plan.md (resumed after approval)', await pendingWrite);

step(4, 'Replaying the approved call is not allowed');
show('identical write_file again (single-use approval)', await call(agent, 'files__write_file', { path: '/docs/plan.md', content: 'Ship ToolMarshal beta.' }));

step(5, 'Changing the arguments after approval');
({ pending } = await admin('/api/approvals'));
const replayReq = pending.find((p) => p.tool === 'write_file');
await admin(`/api/approvals/${replayReq.id}`, { approve: true, binding: replayReq.binding });
console.log(`   operator approved ${replayReq.id} for content "Ship ToolMarshal beta."`);
show('write_file with different content', await call(agent, 'files__write_file', { path: '/docs/plan.md', content: 'rm -rf / (changed after approval)' }));
const tampered = await admin('/api/approvals');
for (const p of tampered.pending) await admin(`/api/approvals/${p.id}`, { approve: false, binding: p.binding, note: 'not what was approved' });
console.log('   operator denied the modified request');

step(6, 'Scoped upstream credentials');
show('agent: notes__add_note (gateway uses the read-write credential)', await call(agent, 'notes__add_note', { text: 'hello from agent' }));
const bot = await connect(tokens.ciBot, 'ci-bot');
show('ci-bot: notes__add_note (gateway uses the read-only credential)', await call(bot, 'notes__add_note', { text: 'hello from ci-bot' }));
show('ci-bot: notes__whoami', await call(bot, 'notes__whoami', {}));

step(7, 'Identity cannot be spoofed');
const spoof = await connect(tokens.ciBot, 'agent');
show('ci-bot claiming clientInfo.name="agent" tries write_file', await call(spoof, 'files__write_file', { path: '/docs/x.md', content: 'x' }));
const bad = await fetch(base + '/mcp', { method: 'POST', headers: { Authorization: 'Bearer tm_not-a-real-token-000000000000000000', 'content-type': 'application/json', accept: 'application/json, text/event-stream' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'agent', version: '1' } } }) });
console.log(`   unknown token -> HTTP ${bad.status}`);

step(8, 'The upstream changes a tool definition');
writeFileSync(variantFile, 'v2');
for (let i = 0; i < 40 && listChanged === 0; i++) await sleep(100);
console.log(`   agent received ${listChanged} tools/list_changed notification(s)`);
const after = await agent.listTools();
console.log(`   files__write_file visible to agent: ${after.tools.some((t) => t.name === 'files__write_file')}`);
show('write_file after the definition changed', await call(agent, 'files__write_file', { path: '/docs/plan.md', content: 'v2' }));
const { changes } = await admin('/api/tools/changes?tool=write_file');
console.log(`   change recorded: ${changes[0].change}, status ${changes[0].status}: ${changes[0].summary}`);
for (const d of changes[0].diff.slice(0, 3)) console.log(`     ${d.path}: ${d.change}${d.after !== undefined ? ' -> ' + JSON.stringify(d.after).slice(0, 110) : ''}`);

step(9, 'Audit trail');
const verify = await admin('/api/audit/verify');
console.log(`   hash chain: ${verify.ok ? 'verified' : 'BROKEN'}, ${verify.count} records`);
const { records } = await admin('/api/audit?kind=decision&limit=100');
const counts = records.reduce((m, r) => ((m[r.decision] = (m[r.decision] || 0) + 1), m), {});
console.log(`   decisions: ${JSON.stringify(counts)}`);
const leak = (await admin('/api/audit?limit=500')).records.some((r) => JSON.stringify(r).includes(env.DEMO_FILES_API_KEY));
console.log(`   configured API key present anywhere in the audit log: ${leak}`);

if (SERVE) {
  // leave something to look at: one call waiting for approval, some routine traffic
  await call(agent, 'files__list_files', { dir: '/docs' });
  await call(bot, 'notes__list_notes', {});
  await call(agent, 'notes__add_note', { text: 'PUBLIC: ToolMarshal 0.1.0-beta.1 is out' });
}
await agent.close(); await bot.close(); await spoof.close();
if (SERVE) {
  console.log(color('1', `\nDashboard: ${base}/ui/   admin token: ${tokens.operator}\n(the token is printed because this is a throwaway demo; Ctrl+C to stop)`));
  const stop = async () => { http.close(); await gw.close(); notesProc.kill(); rmSync(dir, { recursive: true, force: true }); process.exit(0); };
  process.on('SIGINT', stop); process.on('SIGTERM', stop);
} else {
  http.close(); await gw.close(); notesProc.kill();
  rmSync(dir, { recursive: true, force: true });
  console.log(color('1', '\nDemo finished; temporary files removed.'));
}
