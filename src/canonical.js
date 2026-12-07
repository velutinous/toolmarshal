// Canonical JSON (sorted keys, no whitespace) and hashing helpers.
// Used for policy versions, tool fingerprints, approval bindings and the audit chain,
// so two semantically equal objects always produce the same digest.
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export function canonicalize(value) {
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'number' && !Number.isFinite(value)) return 'null';
    if (value === undefined) return 'null';
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return '[' + value.map(canonicalize).join(',') + ']';
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalize(value[k])).join(',') + '}';
}

export function sha256(text) {
  return createHash('sha256').update(text).digest('hex');
}

export function digest(value) {
  return 'sha256:' + sha256(canonicalize(value));
}

export function hmac(key, text) {
  return createHmac('sha256', key).update(text).digest('hex');
}

export function randomId(prefix) {
  return prefix + '_' + randomBytes(9).toString('base64url');
}

export function randomToken() {
  return 'tm_' + randomBytes(24).toString('base64url');
}

/** Constant-time comparison of two hex digests of equal length. */
export function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  return timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

export function hashToken(token) {
  return 'sha256:' + sha256(String(token));
}
