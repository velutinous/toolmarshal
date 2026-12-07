#!/usr/bin/env node
// Interoperability check with third-party MCP software (not part of `npm test`,
// because it downloads packages and needs the Claude Code CLI for one step).
//
//   upstream : @modelcontextprotocol/server-filesystem (official reference server), stdio
//   client 1 : MCP Inspector CLI (@modelcontextprotocol/inspector), Streamable HTTP
//   client 2 : Claude Code CLI (`claude mcp add` + `claude mcp list` health check),
//              run with a throwaway HOME so the user's own configuration is untouched
//   client 3 : ToolMarshal's own stdio bridge, driven by the SDK client over stdio
//
// Writes a JSON summary to stdout. Each check reports pass, fail or skipped (with why).
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { Gateway } from '../../src/gateway.js';
import { createHttpServer } from '../../src/server.js';
import { parseConfig } from '../../src/config.js';
import { randomToken, hashToken } from '../../src/canonical.js';

process.removeAllListeners('warning');
const run = promisify(execFile);
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const FS_PKG = process.env.FS_SERVER_PKG || '@modelcontextprotocol/server-filesystem@2.4.2';
const INSPECTOR_PKG = process.env.INSPECTOR_PKG || '@modelcontextprotocol/inspector@2.18.0';
const results = [];
const record = (name, status, detail) => { results.push({ name, status, detail }); console.error(`${status.padEnd(7)} ${name}${detail ? ` - ${detail}` : ''}`); };

const dir = mkdtempSync(join(tmpdir(), 'tm-interop-'));
const ws = join(dir, 'workspace');
mkdirSync(ws);
writeFileSync(join(ws, 'hello.txt'), 'hello from the reference filesystem server\n');
writeFileSync(join(ws, 'secret.txt'), 'do not read\n');
const tokens = { agent: randomToken(), op: randomToken() };
writeFileSync(join(dir, 'policy.json'), JSON.stringify({
  policyFormat: 1, name: 'interop', default: 'deny',
  approvals: { holdSeconds: 1, requestTtlSeconds: 120, grantUses: 1, grantTtlSeconds: 120 },
  rules: [
    { id: 'no-secret-files', effect: 'deny', servers: ['fs'], tools: ['*'], args: { path: { glob: '**/secret*' } } },
    { id: 'reads', effect: 'allow', servers: ['fs'], tools: ['read_text_file', 'list_directory', 'list_allowed_directories', 'get_file_info'] },
    { id: 'writes', effect: 'approve', servers: ['fs'], tools: ['write_file'], approval: { approvers: ['op'] } },
  ],
}));
const fsCmd = process.env.FS_SERVER_BIN ? { command: process.env.FS_SERVER_BIN, args: [ws] } : { command: 'npx', args: ['-y', FS_PKG, ws] };
const config = parseConfig({
  configFormat: 1, listen: { host: '127.0.0.1', port: 0 }, dataDir: './data', policyFile: './policy.json',
  clients: { agent: { tokenHash: hashToken(tokens.agent) } }, admins: { op: { tokenHash: hashToken(tokens.op) } },
  servers: { fs: { transport: 'stdio', ...fsCmd, timeouts: { connectMs: 120000, callMs: 30000 } } },
}, { baseDir: dir, env: { PATH: process.env.PATH } });

const gw = new Gateway(config);
await gw.start();
const http = createHttpServer(gw);
await new Promise((r) => http.listen(0, '127.0.0.1', r));
const url = `http://127.0.0.1:${http.address().port}/mcp`;
const up = gw.upstreamInfo()[0];
if (up.status === 'ready') record('reference filesystem server connects through ToolMarshal', 'pass', `${up.serverInfo?.name} ${up.serverInfo?.version}, protocol ${up.protocolVersion}, ${up.toolCount} tools`);
else record('reference filesystem server connects through ToolMarshal', 'fail', up.lastError);

// ---- MCP Inspector CLI
const inspector = process.env.INSPECTOR_BIN ? [process.env.INSPECTOR_BIN, []] : ['npx', ['-y', INSPECTOR_PKG]];
async function insp(args) {
  try {
    const { stdout } = await run(inspector[0], [...inspector[1], '--cli', url, '--transport', 'http', '--header', `Authorization: Bearer ${tokens.agent}`, ...args], { timeout: 180000, maxBuffer: 10e6 });
    return stdout;
  } catch (e) {
    // The Inspector CLI exits non-zero when a tool returns isError:true and prints
    // {"error":{"code":"tool_is_error",...}} instead of the result.
    const out = (e.stdout || '') + (e.stderr || '');
    const m = out.match(/\{"error":\{"code":"tool_is_error".*\}\}/);
    if (m) return JSON.stringify({ isError: true, content: [{ type: 'text', text: JSON.parse(m[0]).error.message }] });
    throw e;
  }
}
try {
  const list = JSON.parse(await insp(['--method', 'tools/list']));
  const names = list.tools.map((t) => t.name);
  const ok = names.includes('fs__read_text_file') && names.includes('fs__write_file') && !names.includes('fs__move_file');
  record('Inspector CLI: tools/list via ToolMarshal', ok ? 'pass' : 'fail', `${names.length} tools visible: ${names.join(', ')}`);
  const read = JSON.parse(await insp(['--method', 'tools/call', '--tool-name', 'fs__read_text_file', '--tool-arg', `path=${join(ws, 'hello.txt')}`]));
  record('Inspector CLI: allowed read', !read.isError && /hello from the reference/.test(JSON.stringify(read)) ? 'pass' : 'fail', JSON.stringify(read.content?.[0]?.text || read).slice(0, 120));
  const secret = JSON.parse(await insp(['--method', 'tools/call', '--tool-name', 'fs__read_text_file', '--tool-arg', `path=${join(ws, 'secret.txt')}`]));
  record('Inspector CLI: denied read of secret.txt (argument rule)', secret.isError && !/do not read/.test(JSON.stringify(secret)) ? 'pass' : 'fail', secret.content?.[0]?.text?.slice(0, 120));
  const write = JSON.parse(await insp(['--method', 'tools/call', '--tool-name', 'fs__write_file', '--tool-arg', `path=${join(ws, 'new.txt')}`, 'content=approved write']));
  const pending = gw.approvals.list().pending[0];
  record('Inspector CLI: write needs approval', write.isError && pending && !existsSync(join(ws, 'new.txt')) ? 'pass' : 'fail', write.content?.[0]?.text?.slice(0, 100));
  gw.decideApproval(pending.id, { approve: true, approver: 'op', binding: pending.binding });
  const write2 = JSON.parse(await insp(['--method', 'tools/call', '--tool-name', 'fs__write_file', '--tool-arg', `path=${join(ws, 'new.txt')}`, 'content=approved write']));
  record('Inspector CLI: approved write succeeds on retry', !write2.isError && readFileSync(join(ws, 'new.txt'), 'utf8') === 'approved write' ? 'pass' : 'fail', write2.content?.[0]?.text?.slice(0, 100));
} catch (e) {
  record('Inspector CLI', 'fail', String(e.stderr || e.message).replaceAll(tokens.agent, '<token>').slice(0, 400));
}

// ---- Claude Code
try {
  const { stdout: v } = await run('claude', ['--version'], { timeout: 20000 });
  const home = join(dir, 'claude-home');
  mkdirSync(home);
  const env = { ...process.env, HOME: home, USERPROFILE: home, CLAUDE_CONFIG_DIR: join(home, '.claude') };
  delete env.CLAUDE_CODE_OAUTH_TOKEN; delete env.ANTHROPIC_API_KEY; // health check needs no model access
  await run('claude', ['mcp', 'add', '--transport', 'http', '--scope', 'user', 'toolmarshal', url, '--header', `Authorization: Bearer ${tokens.agent}`], { env, cwd: dir, timeout: 60000 });
  const { stdout } = await run('claude', ['mcp', 'list'], { env, cwd: dir, timeout: 120000 });
  const line = stdout.split('\n').find((l) => l.includes('toolmarshal')) || stdout.trim();
  const redacted = line.replaceAll(tokens.agent, '<token>');
  const sessions = [...http.sessions.values()].length;
  record(`Claude Code ${v.trim()}: connects to ToolMarshal over Streamable HTTP`, /connected/i.test(line) && !/failed/i.test(line) ? 'pass' : 'fail', redacted);
  const audit = gw.store.searchAudit({ kind: 'decision', limit: 500 });
  record('Claude Code: sessions and decisions recorded during the health check', 'info', `open MCP sessions after health check: ${sessions}; decisions so far: ${audit.length}`);
} catch (e) {
  record('Claude Code CLI', e.code === 'ENOENT' ? 'skipped' : 'fail', e.code === 'ENOENT' ? 'claude CLI not installed' : String(e.stderr || e.message).replaceAll(tokens.agent, '<token>').slice(0, 300));
}

// ---- stdio bridge
try {
  const c = new Client({ name: 'interop-stdio', version: '1' }, { capabilities: {} });
  await c.connect(new StdioClientTransport({ command: process.execPath, args: [join(ROOT, 'src', 'cli.js'), 'bridge', '--url', url], env: { PATH: process.env.PATH, TOOLMARSHAL_TOKEN: tokens.agent }, stderr: 'pipe' }));
  const names = (await c.listTools()).tools.map((t) => t.name);
  const r = await c.callTool({ name: 'fs__read_text_file', arguments: { path: join(ws, 'hello.txt') } });
  const d = await c.callTool({ name: 'fs__move_file', arguments: { source: join(ws, 'hello.txt'), destination: join(ws, 'x') } });
  record('stdio bridge: list, allowed call, denied call', names.length && !r.isError && d.isError ? 'pass' : 'fail', `${names.length} tools; read ok=${!r.isError}; move denied=${!!d.isError}`);
  await c.close();
} catch (e) {
  record('stdio bridge', 'fail', e.message);
}

const v = gw.store.verifyAudit();
record('audit chain after interop run', v.ok ? 'pass' : 'fail', `${v.count} records`);
http.close();
await gw.close();
rmSync(dir, { recursive: true, force: true });
console.log(JSON.stringify({ ranAt: new Date().toISOString(), node: process.version, results }, null, 2));
process.exitCode = results.some((r) => r.status === 'fail') ? 1 : 0;
