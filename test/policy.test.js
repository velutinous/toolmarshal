import { test } from 'node:test';
import assert from 'node:assert/strict';
import { compilePolicy, validatePolicy, evaluate, toolVisible, evalConstraint, PolicyError } from '../src/policy.js';

const P = (rules, extra = {}) => compilePolicy({ policyFormat: 1, name: 't', rules, ...extra });
const call = (o) => ({ clientId: 'agent', server: 'files', tool: 'write_file', args: {}, ...o });

test('deny outranks approve outranks allow, regardless of rule order', () => {
  const p = P([
    { id: 'allow-all', effect: 'allow', servers: ['*'], tools: ['*'] },
    { id: 'approve-writes', effect: 'approve', servers: ['files'], tools: ['write_*'] },
    { id: 'deny-secrets', effect: 'deny', servers: ['files'], tools: ['*'], args: { path: { glob: '/secrets/**' } } },
  ]);
  assert.equal(evaluate(p, call({ tool: 'read_file' })).effect, 'allow');
  assert.equal(evaluate(p, call({ args: { path: '/docs/a' } })).effect, 'approve');
  const d = evaluate(p, call({ args: { path: '/secrets/x' } }));
  assert.equal(d.effect, 'deny');
  assert.equal(d.ruleId, 'deny-secrets');
  // reversed order gives identical results
  const r = P([...p.rules].reverse());
  for (const c of [call({ tool: 'read_file' }), call({ args: { path: '/docs/a' } }), call({ args: { path: '/secrets/x' } })]) {
    assert.equal(evaluate(r, c).effect, evaluate(p, c).effect);
  }
});

test('no matching rule falls to the default, which can never be allow', () => {
  assert.equal(evaluate(P([]), call()).effect, 'deny');
  assert.equal(evaluate(P([], { default: 'approve' }), call()).effect, 'approve');
  assert.throws(() => P([], { default: 'allow' }), PolicyError);
});

test('client scoping', () => {
  const p = P([{ id: 'a', effect: 'allow', clients: ['ci-*'], servers: ['files'], tools: ['read_file'] }]);
  assert.equal(evaluate(p, call({ clientId: 'ci-bot', tool: 'read_file' })).effect, 'allow');
  assert.equal(evaluate(p, call({ clientId: 'agent', tool: 'read_file' })).effect, 'deny');
});

test('argument constraints', () => {
  const ok = (c, v) => evalConstraint(c, { present: v !== undefined, value: v }).result;
  assert.equal(ok({ equals: 'x' }, 'x'), true);
  assert.equal(ok({ oneOf: [1, 2] }, 3), false);
  assert.equal(ok({ notOneOf: ['rm'] }, 'ls'), true);
  assert.equal(ok({ pattern: '[a-z]+' }, 'abc'), true);
  assert.equal(ok({ pattern: '[a-z]+' }, 'abc1'), false, 'patterns are anchored');
  assert.equal(ok({ maxLength: 3 }, 'abcd'), false);
  assert.equal(ok({ min: 1, max: 10 }, 11), false);
  assert.equal(ok({ type: 'integer' }, 1.5), false);
  assert.equal(ok({ present: false }, undefined), true);
  assert.equal(ok({ glob: '*.md' }, 'a/b.md'), false, '* does not cross /');
  assert.equal(ok({ glob: '**/*.md' }, 'a/b.md'), true);
  assert.equal(ok({ glob: '**/*.md' }, 'b.md'), true, '**/ matches zero directories');
  assert.equal(ok({ maxLength: 3 }, 12345), 'unknown', 'wrong type cannot be evaluated');
  assert.equal(ok({ equals: 'x' }, undefined), false, 'missing argument');
});

test('pathWithin normalises traversal', () => {
  const ok = (v) => evalConstraint({ pathWithin: '/docs' }, { present: true, value: v }).result;
  assert.equal(ok('/docs/a.md'), true);
  assert.equal(ok('docs/a.md'), true);
  assert.equal(ok('/docs'), true);
  assert.equal(ok('/docs/../secrets/x'), false);
  assert.equal(ok('/docs/../../etc/passwd'), false);
  assert.equal(ok('/docsevil/x'), false, 'prefix of a sibling directory');
  assert.equal(ok('/docs/a\0b'), false);
});

test('a type mismatch fails closed: allow does not match, deny does', () => {
  const p = P([
    { id: 'allow-small', effect: 'allow', servers: ['files'], tools: ['write_file'], args: { content: { maxLength: 10 } } },
  ]);
  assert.equal(evaluate(p, call({ args: { content: ['not', 'a', 'string', 'but', 'long', 'array', 'x', 'y', 'z', 'w', 'v'] } })).effect, 'deny');
  const q = P([
    { id: 'allow-all', effect: 'allow', servers: ['files'], tools: ['*'] },
    { id: 'deny-long', effect: 'deny', servers: ['files'], tools: ['*'], args: { path: { glob: '/secrets/**' } } },
  ]);
  const d = evaluate(q, call({ args: { path: { nested: '/secrets/x' } } }));
  assert.equal(d.effect, 'deny', 'deny rule matches when its condition cannot be evaluated');
  assert.match(d.trace.find((t) => t.rule === 'deny-long').why, /fail closed/);
});

test('trace explains every rule', () => {
  const p = P([
    { id: 'r1', effect: 'allow', servers: ['notes'], tools: ['*'] },
    { id: 'r2', effect: 'allow', servers: ['files'], tools: ['read_file'], args: { path: { pathWithin: '/docs' } } },
  ]);
  const d = evaluate(p, call({ tool: 'read_file', args: { path: '/etc/passwd' } }));
  assert.equal(d.effect, 'deny');
  assert.equal(d.trace.length, 2);
  assert.match(d.trace[0].why, /server "files" not in/);
  assert.match(d.trace[1].why, /pathWithin/);
});

test('validation reports precise, actionable errors', () => {
  const errs = validatePolicy({ policyFormat: 1, name: 'x', rules: [
    { id: 'a', effect: 'allow', servers: ['*'], tools: ['*'], args: { p: { regex: 'x' } } },
    { id: 'a', effect: 'permit', servers: ['*'] },
    { id: 'c', effect: 'allow', servers: ['*'], tools: ['*'], args: { p: { pattern: '(' } } },
    { id: 'd', effect: 'allow', servers: ['*'], tools: ['*'], approval: { uses: 1 } },
  ], limits: [{ id: 'l' }], extra: 1 });
  const paths = errs.map((e) => `${e.path} ${e.message}`).join('\n');
  assert.match(paths, /\$\.extra unknown field/);
  assert.match(paths, /rules\[0\]\.args\.p\.regex unknown operator/);
  assert.match(paths, /rules\[1\]\.id duplicate rule id/);
  assert.match(paths, /rules\[1\]\.effect/);
  assert.match(paths, /rules\[1\]\.tools required/);
  assert.match(paths, /rules\[2\]\.args\.p\.pattern invalid regular expression/);
  assert.match(paths, /rules\[3\]\.approval only valid/);
  assert.match(paths, /limits\[0\] needs "rate"/);
});

test('unknown clients and servers in rules are rejected (typo protection)', () => {
  assert.throws(() => compilePolicy({ policyFormat: 1, name: 'x', rules: [{ id: 'a', effect: 'allow', clients: ['agnet'], servers: ['files'], tools: ['*'] }] }, { knownClients: ['agent'], knownServers: ['files'] }), /unknown client "agnet"/);
  assert.throws(() => compilePolicy({ policyFormat: 1, name: 'x', rules: [{ id: 'a', effect: 'allow', servers: ['fils'], tools: ['*'] }] }, { knownClients: ['agent'], knownServers: ['files'] }), /unknown server "fils"/);
});

test('policy version is a content digest, independent of key order', () => {
  const a = compilePolicy({ policyFormat: 1, name: 'x', rules: [{ id: 'a', effect: 'allow', servers: ['*'], tools: ['*'] }] });
  const b = compilePolicy({ rules: [{ tools: ['*'], servers: ['*'], effect: 'allow', id: 'a' }], name: 'x', policyFormat: 1 });
  assert.equal(a.version, b.version);
  assert.match(a.version, /^sha256:[0-9a-f]{64}$/);
});

test('tool visibility hides tools that can never be allowed', () => {
  const p = P([
    { id: 'a', effect: 'allow', servers: ['files'], tools: ['read_file'] },
    { id: 'd', effect: 'deny', servers: ['files'], tools: ['delete_file'] },
    { id: 'w', effect: 'approve', servers: ['files'], tools: ['write_file'], args: { path: { pathWithin: '/docs' } } },
  ]);
  const v = (tool) => toolVisible(p, { clientId: 'agent', server: 'files', tool });
  assert.equal(v('read_file'), true);
  assert.equal(v('write_file'), true);
  assert.equal(v('delete_file'), false);
  assert.equal(v('slow_task'), false);
});
