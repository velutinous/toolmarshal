// Small, predictable glob matcher.
//   *   any run of characters except "/"
//   **  any run of characters including "/"
//   ?   one character except "/"
// Everything else is literal. Matching is anchored and case-sensitive.

const cache = new Map();

export function globToRegExp(glob) {
  let cached = cache.get(glob);
  if (cached) return cached;
  let re = '^';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*') {
      if (glob[i + 1] === '*') {
        // "**/" also matches zero directories
        if (glob[i + 2] === '/') { re += '(?:.*/)?'; i += 2; } else { re += '.*'; i += 1; }
      } else re += '[^/]*';
    } else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  re += '$';
  cached = new RegExp(re, 's');
  if (cache.size > 2000) cache.clear();
  cache.set(glob, cached);
  return cached;
}

export function globMatch(glob, value) {
  return typeof value === 'string' && globToRegExp(glob).test(value);
}

export function anyGlob(globs, value) {
  return globs.some((g) => globMatch(g, value));
}
