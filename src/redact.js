// Secret redaction.
//
// Two layers:
//  1. Known secret values: every credential ToolMarshal resolves from the environment
//     (upstream tokens, env vars passed to upstream processes) is registered here and
//     replaced wherever it appears - in tool results sent to the model, in error
//     messages and in audit records.
//  2. Pattern and key-name heuristics for secrets ToolMarshal did not issue (API keys
//     typed into tool arguments, private keys in file contents, ...). These apply to
//     audit/log data only, never to tool results, so the model's data is not altered
//     by guesses.

const PATTERNS = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '[REDACTED:private-key]'],
  [/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/g, '[REDACTED:github-token]'],
  [/\bgithub_pat_[A-Za-z0-9_]{40,}\b/g, '[REDACTED:github-token]'],
  [/\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b/g, '[REDACTED:api-key]'],
  [/\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g, '[REDACTED:slack-token]'],
  [/\bAKIA[0-9A-Z]{16}\b/g, '[REDACTED:aws-key-id]'],
  [/\bAIza[0-9A-Za-z_-]{35}\b/g, '[REDACTED:google-api-key]'],
  [/\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b/g, '[REDACTED:stripe-key]'],
  [/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[REDACTED:jwt]'],
  [/\btm_[A-Za-z0-9_-]{32}\b/g, '[REDACTED:toolmarshal-token]'],
  [/(\bBearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi, '$1[REDACTED]'],
  [/(\b(?:password|passwd|secret|api[_-]?key|token)\s*[=:]\s*)("?)[^\s"',;]{6,}\2/gi, '$1$2[REDACTED]$2'],
];

const SENSITIVE_KEY = /^(?:.*[_-])?(?:password|passwd|secret|token|api[_-]?key|apikey|authorization|auth|cookie|credential|private[_-]?key|access[_-]?key)s?$/i;

export class Redactor {
  constructor() {
    /** @type {Map<string,string>} value -> label */
    this.known = new Map();
  }

  /** Register a secret value. Values shorter than 6 chars are ignored (too collision-prone). */
  addSecret(value, label = 'secret') {
    if (typeof value !== 'string' || value.length < 6) return;
    this.known.set(value, label);
  }

  /** Replace known secret values only. Safe for model-visible data. */
  scrubKnown(text) {
    if (typeof text !== 'string' || this.known.size === 0) return text;
    let out = text;
    // Longest first so a secret that contains another is replaced whole.
    const values = [...this.known.keys()].sort((a, b) => b.length - a.length);
    for (const v of values) {
      if (out.includes(v)) out = out.split(v).join(`[REDACTED:${this.known.get(v)}]`);
    }
    return out;
  }

  /** Known values plus heuristic patterns. For logs, audit records and reports. */
  scrubText(text) {
    if (typeof text !== 'string') return text;
    let out = this.scrubKnown(text);
    for (const [re, rep] of PATTERNS) out = out.replace(re, rep);
    return out;
  }

  /** Deep-redact a JSON value for audit storage. */
  scrubValue(value, depth = 0) {
    if (depth > 32) return '[REDACTED:too-deep]';
    if (typeof value === 'string') return this.scrubText(value);
    if (Array.isArray(value)) return value.map((v) => this.scrubValue(v, depth + 1));
    if (value && typeof value === 'object') {
      const out = {};
      for (const [k, v] of Object.entries(value)) {
        out[k] = SENSITIVE_KEY.test(k) && v != null && v !== '' ? '[REDACTED]' : this.scrubValue(v, depth + 1);
      }
      return out;
    }
    return value;
  }

  /** Deep-scrub known secrets from a value that goes back to the model (tool results). */
  scrubKnownValue(value, depth = 0) {
    if (this.known.size === 0) return value;
    if (depth > 64) return value;
    if (typeof value === 'string') return this.scrubKnown(value);
    if (Array.isArray(value)) return value.map((v) => this.scrubKnownValue(v, depth + 1));
    if (value && typeof value === 'object') {
      const out = {};
      for (const [k, v] of Object.entries(value)) out[k] = this.scrubKnownValue(v, depth + 1);
      return out;
    }
    return value;
  }
}
