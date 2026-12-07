#!/usr/bin/env node
// toolmarshal command line.
import { parseArgs } from 'node:util';
import { writeFileSync, mkdirSync, existsSync, readFileSync, chmodSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { loadConfig } from './config.js';
import { Gateway } from './gateway.js';
import { createHttpServer } from './server.js';
import { randomToken, hashToken } from './canonical.js';
import { compilePolicy } from './policy.js';
import { buildReport } from './report.js';
import { runBridge } from './bridge.js';
import { VERSION } from './version.js';

process.removeAllListeners('warning');
process.on('warning', (w) => { if (w.name !== 'ExperimentalWarning') console.error(w); });

const HELP = `ToolMarshal ${VERSION} - policy gateway for MCP tools

Usage:
  toolmarshal init [dir]                 create a starter config, policy and tokens
  toolmarshal serve [-c config.json]     run the gateway, admin API and dashboard
  toolmarshal validate [-c config.json] [--policy file]
  toolmarshal simulate -c config.json --client ID --tool SERVER__TOOL [--args JSON]
  toolmarshal token <id>                 generate a token and the hash for the config
  toolmarshal audit verify [-c config.json]
  toolmarshal audit export [-c config.json] [--format json|csv|md] [--since ISO]
  toolmarshal bridge --url http://127.0.0.1:7410/mcp
                                         stdio bridge; reads TOOLMARSHAL_TOKEN

Default config path: ./toolmarshal.config.json`;

const argv = process.argv.slice(2);
const cmd = argv[0];

function opts(extra = {}) {
  return parseArgs({
    args: argv.slice(1), allowPositionals: true, strict: true,
    options: { config: { type: 'string', short: 'c', default: 'toolmarshal.config.json' }, ...extra },
  });
}

function fail(msg, code = 1) { console.error(msg); process.exit(code); }

async function main() {
  switch (cmd) {
    case undefined: case '-h': case '--help': case 'help': console.log(HELP); return;
    case '-v': case '--version': console.log(VERSION); return;
    case 'token': {
      const id = argv[1] || 'client';
      const token = randomToken();
      console.log(`token for "${id}" (give it to that client; it is shown only once):\n  ${token}\n\nconfig entry:\n  "${id}": { "tokenHash": "${hashToken(token)}" }`);
      return;
    }
    case 'init': return init(resolve(argv[1] || '.'));
    case 'validate': {
      const { values } = opts({ policy: { type: 'string' } });
      const config = loadConfig(values.config);
      const file = values.policy || config.policyFile;
      const policy = compilePolicy(JSON.parse(readFileSync(file, 'utf8')), { knownClients: Object.keys(config.clients), knownServers: Object.keys(config.servers) });
      console.log(`config OK: ${Object.keys(config.servers).length} server(s), ${Object.keys(config.clients).length} client(s), ${Object.keys(config.admins).length} admin(s)`);
      console.log(`policy OK: "${policy.name}" ${policy.version} (${policy.rules.length} rules, ${policy.limits.length} limits, default ${policy.default})`);
      return;
    }
    case 'simulate': {
      const { values } = opts({ client: { type: 'string' }, tool: { type: 'string' }, args: { type: 'string', default: '{}' }, policy: { type: 'string' } });
      if (!values.client || !values.tool) fail('simulate needs --client and --tool SERVER__TOOL');
      const config = loadConfig(values.config);
      const gw = new Gateway(config);
      gw.loadPolicyFile('cli');
      if (!gw.policy) fail(gw.policyError.message);
      const i = values.tool.indexOf('__');
      if (i <= 0) fail('--tool must be SERVER__TOOL, e.g. files__write_file');
      let args;
      try { args = JSON.parse(values.args); } catch (e) { fail(`--args is not valid JSON: ${e.message}`); }
      const policyDoc = values.policy ? JSON.parse(readFileSync(values.policy, 'utf8')) : undefined;
      const r = gw.simulate({ clientId: values.client, server: values.tool.slice(0, i), tool: values.tool.slice(i + 2), args }, policyDoc);
      if (r.errors) fail('policy invalid:\n' + r.errors.map((e) => `  ${e.path}: ${e.message}`).join('\n'));
      console.log(`decision: ${r.decision.toUpperCase()}  (stage: ${r.stage}${r.ruleId ? `, rule: ${r.ruleId}` : ''})\nreason:   ${r.reason}\n`);
      for (const s of r.stages) {
        console.log(`${s.ok ? '  ok ' : ' FAIL'} ${s.stage.padEnd(10)} ${s.detail}`);
        for (const t of s.trace || []) console.log(`        ${t.matched ? 'match' : '  -  '} ${t.effect.padEnd(7)} ${t.rule}: ${t.why}`);
      }
      console.log('\n(offline simulation uses the tool definitions recorded in the data directory; limits and approvals are not consumed)');
      gw.store.close();
      process.exitCode = r.decision === 'allow' ? 0 : r.decision === 'approve' ? 3 : 2;
      return;
    }
    case 'audit': {
      const sub = argv[1];
      argv.splice(1, 1);
      const { values } = opts({ format: { type: 'string', default: 'json' }, since: { type: 'string' }, until: { type: 'string' }, client: { type: 'string' } });
      const config = loadConfig(values.config);
      const gw = new Gateway(config);
      if (sub === 'verify') {
        const v = gw.store.verifyAudit();
        console.log(v.ok ? `audit chain OK: ${v.count} records, head ${v.head}${v.keyed ? ' (HMAC-keyed)' : ' (unkeyed: set auditKeyEnv for keyed hashes)'}` : `audit chain BROKEN at record ${v.firstBadSeq}: ${v.problem}`);
        process.exitCode = v.ok ? 0 : 4;
      } else if (sub === 'export') {
        gw.loadPolicyFile('cli');
        const r = buildReport(gw, { since: values.since, until: values.until, client: values.client });
        process.stdout.write(values.format === 'csv' ? r.csv : values.format === 'md' ? r.markdown : JSON.stringify(r.json, null, 2) + '\n');
      } else fail('usage: toolmarshal audit verify|export');
      gw.store.close();
      return;
    }
    case 'bridge': {
      const { values } = parseArgs({ args: argv.slice(1), options: { url: { type: 'string', default: 'http://127.0.0.1:7410/mcp' } } });
      await runBridge({ url: values.url, token: process.env.TOOLMARSHAL_TOKEN });
      return;
    }
    case 'serve': {
      const { values } = opts();
      if (!existsSync(values.config)) fail(`config not found: ${values.config}\nCreate one with: toolmarshal init`);
      const config = loadConfig(values.config);
      const gw = new Gateway(config);
      gw.on('audit-error', (e) => console.error(`AUDIT WRITE FAILED: ${e.message}`));
      await gw.start();
      const server = createHttpServer(gw, { log: (m) => console.error(m) });
      await new Promise((res, rej) => { server.once('error', rej); server.listen(config.listen.port, config.listen.host, res); });
      const a = server.address();
      const base = `http://${a.family === 'IPv6' ? `[${a.address}]` : a.address}:${a.port}`;
      console.error(`ToolMarshal ${VERSION}\n  MCP endpoint: ${base}/mcp\n  dashboard:    ${base}/ui/\n  policy:       ${gw.policy.name} ${gw.policy.version.slice(0, 19)}`);
      for (const u of gw.upstreamInfo()) console.error(`  upstream ${u.key}: ${u.status}${u.lastError ? ` (${u.lastError})` : ''}, ${u.toolCount} tools`);
      const stop = async () => { console.error('shutting down'); server.close(); await gw.close(); process.exit(0); };
      process.on('SIGINT', stop);
      process.on('SIGTERM', stop);
      return;
    }
    default: fail(`unknown command "${cmd}"\n\n${HELP}`);
  }
}

function init(dir) {
  mkdirSync(dir, { recursive: true });
  const cfgPath = join(dir, 'toolmarshal.config.json');
  if (existsSync(cfgPath)) fail(`${cfgPath} already exists; not overwriting`);
  const agent = randomToken();
  const admin = randomToken();
  const config = {
    configFormat: 1,
    listen: { host: '127.0.0.1', port: 7410 },
    dataDir: './data',
    policyFile: './policy.json',
    clients: { agent: { tokenHash: hashToken(agent), description: 'your MCP client' } },
    admins: { admin: { tokenHash: hashToken(admin), description: 'dashboard / approvals' } },
    servers: {
      files: {
        transport: 'stdio', command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem@2.4.2', './workspace'],
        description: 'reference filesystem server limited to ./workspace',
      },
    },
  };
  const policy = {
    policyFormat: 1, name: 'starter', default: 'deny',
    toolChanges: { onNew: 'trust', onChange: 'quarantine' },
    rules: [
      { id: 'read-workspace', effect: 'allow', servers: ['files'], tools: ['read_*', 'list_*', 'search_files', 'get_file_info', 'directory_tree'], description: 'reading is allowed' },
      { id: 'writes-need-approval', effect: 'approve', servers: ['files'], tools: ['write_file', 'edit_file', 'create_directory', 'move_file'], description: 'every write needs a human approval' },
    ],
    limits: [{ id: 'per-client', rate: { max: 120, windowSeconds: 60 }, concurrency: 4 }],
  };
  writeFileSync(cfgPath, JSON.stringify(config, null, 2) + '\n');
  writeFileSync(join(dir, 'policy.json'), JSON.stringify(policy, null, 2) + '\n');
  mkdirSync(join(dir, 'workspace'), { recursive: true });
  const secretsPath = join(dir, 'tokens.local.txt');
  writeFileSync(secretsPath, `# ToolMarshal tokens - keep private, do not commit\nagent=${agent}\nadmin=${admin}\n`, { mode: 0o600 });
  try { chmodSync(secretsPath, 0o600); } catch { /* windows */ }
  console.log(`Created in ${dir}:
  toolmarshal.config.json   gateway config (token hashes only)
  policy.json               starter policy: reads allowed, writes need approval
  tokens.local.txt          the two tokens (mode 600) - keep private

Next:
  cd ${dir} && toolmarshal serve
  open http://127.0.0.1:7410/ui/ and sign in with the admin token
  connect your MCP client to http://127.0.0.1:7410/mcp with header
    Authorization: Bearer <agent token>`);
}

main().catch((e) => fail(e.message || String(e)));
