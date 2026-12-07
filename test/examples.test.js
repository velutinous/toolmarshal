// The example config and policy in examples/ must stay valid.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseConfig } from '../src/config.js';
import { compilePolicy, evaluate } from '../src/policy.js';
import { hashToken } from '../src/canonical.js';

const EX = join(dirname(fileURLToPath(import.meta.url)), '..', 'examples');
const read = (f) => JSON.parse(readFileSync(join(EX, f), 'utf8'));

test('examples/toolmarshal.config.json and examples/policy.json are valid together', () => {
  const env = {
    PATH: '/usr/bin', TOOLMARSHAL_AUDIT_KEY: 'k'.repeat(32), TICKETS_RW_TOKEN: 'rw-placeholder', TICKETS_RO_TOKEN: 'ro-placeholder',
    AGENT_TOKEN_HASH: hashToken('a'), CI_BOT_TOKEN_HASH: hashToken('b'), LEAD_SAM_TOKEN_HASH: hashToken('c'),
  };
  const config = parseConfig(read('toolmarshal.config.json'), { baseDir: EX, env });
  const policy = compilePolicy(read('policy.json'), { knownClients: Object.keys(config.clients), knownServers: Object.keys(config.servers) });
  const d = (clientId, server, tool, args) => evaluate(policy, { clientId, server, tool, args }).effect;
  assert.equal(d('agent', 'files', 'read_text_file', { path: 'workspace/a.md' }), 'allow');
  assert.equal(d('agent', 'files', 'read_text_file', { path: 'workspace/.env' }), 'deny');
  assert.equal(d('agent', 'files', 'write_file', { path: 'workspace/a.md', content: 'x' }), 'approve');
  assert.equal(d('ci-bot', 'files', 'write_file', { path: 'workspace/a.md', content: 'x' }), 'deny');
  assert.equal(d('agent', 'files', 'move_file', { source: 'a', destination: 'b' }), 'deny');
  assert.equal(d('agent', 'tickets', 'close_ticket', { id: 1 }), 'approve');
  assert.equal(config.servers.tickets.credentialProfiles['ci-bot'].headers.Authorization, 'Bearer ro-placeholder');
});
