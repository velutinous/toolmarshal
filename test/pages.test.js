// The static GitHub Pages demo runs src/policy.js in the browser with a stand-in for
// node:path. The stand-in must normalise paths exactly like Node, or pathWithin would
// behave differently on the demo page than in the gateway.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { posix } from 'node:path';
import { posix as shim } from '../pages/engine/node-path.js';

test('pages/engine/node-path.js normalises absolute paths like node:path', () => {
  const parts = ['', '.', '..', 'docs', 'a', 'b.txt', '...', '.env', 'x y', '%2e%2e'];
  let n = 0;
  for (const a of parts) for (const b of parts) for (const c of parts) for (const trail of ['', '/']) {
    const p = `/${a}/${b}/${c}${trail}`;
    const strip = (s) => (s.length > 1 && s.endsWith('/') ? s.slice(0, -1) : s);
    assert.equal(strip(shim.normalize(p)), strip(posix.normalize(p)), p);
    n++;
  }
  for (const p of ['/', '//', '/../..', '/docs/../../etc/passwd', '/docs//./a/', '/a/b/../../../c']) assert.equal(shim.normalize(p).replace(/(.)\/$/, '$1'), posix.normalize(p).replace(/(.)\/$/, '$1'), p);
  assert.ok(n > 1000);
});
