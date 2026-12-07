// Browser stand-in for the one function src/policy.js uses from node:path:
// posix.normalize, with the same semantics for absolute paths.
export const posix = {
  normalize(p) {
    const abs = p.startsWith('/');
    const out = [];
    for (const seg of p.split('/')) {
      if (seg === '' || seg === '.') continue;
      if (seg === '..') { if (out.length && out[out.length - 1] !== '..') out.pop(); else if (!abs) out.push('..'); continue; }
      out.push(seg);
    }
    const s = (abs ? '/' : '') + out.join('/');
    return s || (abs ? "/" : ".");
  },
};
