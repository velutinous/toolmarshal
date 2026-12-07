// Tool-definition fingerprints and structural diffs.
//
// A fingerprint is the SHA-256 of the canonical JSON of everything a server says about a
// tool (name, title, description, input/output schema, annotations, icons, _meta...).
// Any change to what the model is shown, or to what arguments are accepted, changes it.
//
// An unchanged fingerprint does NOT prove the server's behaviour is unchanged: the
// server can change what a tool does without changing how it describes it.
import { digest } from './canonical.js';

export function fingerprintTool(tool) {
  return digest(tool);
}

/** Structural diff of two JSON values. Returns [{path, change, before, after}]. */
export function diffJson(before, after, path = '$', out = []) {
  if (out.length > 200) return out;
  const tb = kind(before);
  const ta = kind(after);
  if (tb !== ta) { out.push({ path, change: 'changed', before, after }); return out; }
  if (tb === 'object') {
    const keys = [...new Set([...Object.keys(before), ...Object.keys(after)])].sort();
    for (const k of keys) {
      const p = /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(k) ? `${path}.${k}` : `${path}[${JSON.stringify(k)}]`;
      if (!(k in after)) out.push({ path: p, change: 'removed', before: before[k] });
      else if (!(k in before)) out.push({ path: p, change: 'added', after: after[k] });
      else diffJson(before[k], after[k], p, out);
    }
    return out;
  }
  if (tb === 'array') {
    const n = Math.max(before.length, after.length);
    for (let i = 0; i < n; i++) {
      if (i >= after.length) out.push({ path: `${path}[${i}]`, change: 'removed', before: before[i] });
      else if (i >= before.length) out.push({ path: `${path}[${i}]`, change: 'added', after: after[i] });
      else diffJson(before[i], after[i], `${path}[${i}]`, out);
    }
    return out;
  }
  if (before !== after) out.push({ path, change: 'changed', before, after });
  return out;
}

function kind(v) {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'array';
  return typeof v;
}

/** One-line human summary of a diff, e.g. "description changed; inputSchema.properties.cc added". */
export function summariseDiff(diff) {
  if (!diff.length) return 'no differences';
  const parts = diff.slice(0, 4).map((d) => `${d.path.replace(/^\$\.?/, '') || '(root)'} ${d.change}`);
  return parts.join('; ') + (diff.length > 4 ? `; +${diff.length - 4} more` : '');
}
