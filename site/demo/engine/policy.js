// Copied from src/policy.js by scripts/build-pages.mjs (only the two imports are rewritten).
// Policy format, validation and evaluation.
//
// A policy is a JSON document (policyFormat: 1). Every rule names an effect
// (allow | deny | approve) and a scope (clients, servers, tools: glob lists) plus
// optional argument constraints. Precedence is fixed and does not depend on rule order:
//
//     deny  >  approve  >  allow  >  policy default
//
// Rule order only decides which rule is *reported* when several rules with the same
// effect match. The default may be "deny" or "approve" - never "allow" - so a call that
// no rule covers is never silently permitted.
import { posix } from './node-path.js';
import { anyGlob, globMatch } from './glob.js';
import { digest } from './digest.js';

export const POLICY_FORMAT = 1;
const EFFECTS = ['allow', 'deny', 'approve'];
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const OPS = {
  equals: 'any', oneOf: 'array', notOneOf: 'array', glob: 'string', notGlob: 'string',
  pattern: 'string', notPattern: 'string', minLength: 'integer', maxLength: 'integer',
  min: 'number', max: 'number', type: 'string', present: 'boolean', pathWithin: 'string',
  maxItems: 'integer',
};
const JSON_TYPES = ['string', 'number', 'integer', 'boolean', 'object', 'array', 'null'];

export const DEFAULT_APPROVALS = Object.freeze({
  requestTtlSeconds: 600, holdSeconds: 30, grantUses: 1, grantTtlSeconds: 300,
});

export class PolicyError extends Error {
  constructor(errors) {
    super('Invalid policy:\n' + errors.map((e) => `  - ${e.path}: ${e.message}`).join('\n'));
    this.errors = errors;
  }
}

function isObj(v) { return v && typeof v === 'object' && !Array.isArray(v); }

function checkKeys(obj, allowed, path, errors) {
  for (const k of Object.keys(obj)) {
    if (!allowed.includes(k)) errors.push({ path: `${path}.${k}`, message: `unknown field "${k}" (allowed: ${allowed.join(', ')})` });
  }
}

function checkGlobList(v, path, errors) {
  if (v === undefined) return;
  if (!Array.isArray(v) || v.length === 0 || !v.every((s) => typeof s === 'string' && s.length > 0 && s.length <= 200)) {
    errors.push({ path, message: 'must be a non-empty array of non-empty strings (globs)' });
  }
}

function checkPositiveInt(v, path, errors, { min = 1, max = 1e9 } = {}) {
  if (v === undefined) return;
  if (!Number.isInteger(v) || v < min || v > max) errors.push({ path, message: `must be an integer between ${min} and ${max}` });
}

function checkConstraint(c, path, errors) {
  if (!isObj(c) || Object.keys(c).length === 0) {
    errors.push({ path, message: 'must be an object with at least one operator' });
    return;
  }
  for (const [op, val] of Object.entries(c)) {
    const want = OPS[op];
    const p = `${path}.${op}`;
    if (!want) { errors.push({ path: p, message: `unknown operator "${op}" (allowed: ${Object.keys(OPS).join(', ')})` }); continue; }
    if (want === 'array' && !Array.isArray(val)) errors.push({ path: p, message: 'must be an array' });
    if (want === 'string' && typeof val !== 'string') errors.push({ path: p, message: 'must be a string' });
    if (want === 'boolean' && typeof val !== 'boolean') errors.push({ path: p, message: 'must be true or false' });
    if (want === 'number' && typeof val !== 'number') errors.push({ path: p, message: 'must be a number' });
    if (want === 'integer' && (!Number.isInteger(val) || val < 0)) errors.push({ path: p, message: 'must be a non-negative integer' });
    if ((op === 'pattern' || op === 'notPattern') && typeof val === 'string') {
      try { new RegExp(val, 'u'); } catch (e) { errors.push({ path: p, message: `invalid regular expression: ${e.message}` }); }
      if (val.length > 500) errors.push({ path: p, message: 'pattern longer than 500 characters' });
    }
    if (op === 'type' && !JSON_TYPES.includes(val)) errors.push({ path: p, message: `must be one of ${JSON_TYPES.join(', ')}` });
    if (op === 'pathWithin' && typeof val === 'string' && !val.startsWith('/')) errors.push({ path: p, message: 'must be an absolute POSIX path, e.g. "/notes"' });
  }
}

/** Validate a policy document. Returns a list of {path, message}; empty means valid. */
export function validatePolicy(doc) {
  const errors = [];
  if (!isObj(doc)) return [{ path: '$', message: 'policy must be a JSON object' }];
  checkKeys(doc, ['$schema', 'policyFormat', 'name', 'description', 'default', 'hideDeniedTools', 'toolChanges', 'approvals', 'rules', 'limits'], '$', errors);
  if (doc.policyFormat !== POLICY_FORMAT) errors.push({ path: '$.policyFormat', message: `must be ${POLICY_FORMAT}` });
  if (typeof doc.name !== 'string' || !doc.name.trim()) errors.push({ path: '$.name', message: 'required, non-empty string' });
  if (doc.default !== undefined && !['deny', 'approve'].includes(doc.default)) {
    errors.push({ path: '$.default', message: 'must be "deny" or "approve" (an allow-by-default policy is not supported)' });
  }
  if (doc.hideDeniedTools !== undefined && typeof doc.hideDeniedTools !== 'boolean') errors.push({ path: '$.hideDeniedTools', message: 'must be true or false' });
  if (doc.toolChanges !== undefined) {
    if (!isObj(doc.toolChanges)) errors.push({ path: '$.toolChanges', message: 'must be an object' });
    else {
      checkKeys(doc.toolChanges, ['onNew', 'onChange'], '$.toolChanges', errors);
      if (doc.toolChanges.onNew !== undefined && !['trust', 'quarantine'].includes(doc.toolChanges.onNew)) errors.push({ path: '$.toolChanges.onNew', message: 'must be "trust" or "quarantine"' });
      if (doc.toolChanges.onChange !== undefined && !['trust', 'quarantine'].includes(doc.toolChanges.onChange)) errors.push({ path: '$.toolChanges.onChange', message: 'must be "trust" or "quarantine"' });
    }
  }
  if (doc.approvals !== undefined) {
    if (!isObj(doc.approvals)) errors.push({ path: '$.approvals', message: 'must be an object' });
    else {
      checkKeys(doc.approvals, Object.keys(DEFAULT_APPROVALS), '$.approvals', errors);
      checkPositiveInt(doc.approvals.requestTtlSeconds, '$.approvals.requestTtlSeconds', errors, { max: 86400 });
      checkPositiveInt(doc.approvals.holdSeconds, '$.approvals.holdSeconds', errors, { min: 0, max: 600 });
      checkPositiveInt(doc.approvals.grantUses, '$.approvals.grantUses', errors, { max: 100 });
      checkPositiveInt(doc.approvals.grantTtlSeconds, '$.approvals.grantTtlSeconds', errors, { max: 86400 });
    }
  }
  if (!Array.isArray(doc.rules)) errors.push({ path: '$.rules', message: 'required array' });
  const ids = new Set();
  (Array.isArray(doc.rules) ? doc.rules : []).forEach((r, i) => {
    const p = `$.rules[${i}]`;
    if (!isObj(r)) { errors.push({ path: p, message: 'must be an object' }); return; }
    checkKeys(r, ['id', 'effect', 'description', 'clients', 'servers', 'tools', 'args', 'approval'], p, errors);
    if (typeof r.id !== 'string' || !ID_RE.test(r.id)) errors.push({ path: `${p}.id`, message: 'required; letters, digits, "_", "-", "." (max 64)' });
    else if (ids.has(r.id)) errors.push({ path: `${p}.id`, message: `duplicate rule id "${r.id}"` });
    else ids.add(r.id);
    if (!EFFECTS.includes(r.effect)) errors.push({ path: `${p}.effect`, message: 'must be "allow", "deny" or "approve"' });
    checkGlobList(r.clients, `${p}.clients`, errors);
    checkGlobList(r.servers, `${p}.servers`, errors);
    checkGlobList(r.tools, `${p}.tools`, errors);
    if (r.servers === undefined) errors.push({ path: `${p}.servers`, message: 'required (use ["*"] to mean every server explicitly)' });
    if (r.tools === undefined) errors.push({ path: `${p}.tools`, message: 'required (use ["*"] to mean every tool explicitly)' });
    if (r.args !== undefined) {
      if (!isObj(r.args)) errors.push({ path: `${p}.args`, message: 'must be an object mapping argument paths to constraints' });
      else for (const [k, c] of Object.entries(r.args)) {
        if (!/^[A-Za-z0-9_$-]+(\.[A-Za-z0-9_$-]+)*$/.test(k)) errors.push({ path: `${p}.args`, message: `invalid argument path "${k}" (use dotted keys like "options.mode")` });
        checkConstraint(c, `${p}.args.${k}`, errors);
      }
    }
    if (r.approval !== undefined) {
      if (r.effect !== 'approve') errors.push({ path: `${p}.approval`, message: 'only valid on rules with effect "approve"' });
      if (!isObj(r.approval)) errors.push({ path: `${p}.approval`, message: 'must be an object' });
      else {
        checkKeys(r.approval, ['approvers', 'uses', 'grantTtlSeconds'], `${p}.approval`, errors);
        checkGlobList(r.approval.approvers, `${p}.approval.approvers`, errors);
        checkPositiveInt(r.approval.uses, `${p}.approval.uses`, errors, { max: 100 });
        checkPositiveInt(r.approval.grantTtlSeconds, `${p}.approval.grantTtlSeconds`, errors, { max: 86400 });
      }
    }
  });
  if (doc.limits !== undefined && !Array.isArray(doc.limits)) errors.push({ path: '$.limits', message: 'must be an array' });
  (Array.isArray(doc.limits) ? doc.limits : []).forEach((l, i) => {
    const p = `$.limits[${i}]`;
    if (!isObj(l)) { errors.push({ path: p, message: 'must be an object' }); return; }
    checkKeys(l, ['id', 'clients', 'servers', 'tools', 'per', 'rate', 'concurrency'], p, errors);
    if (typeof l.id !== 'string' || !ID_RE.test(l.id)) errors.push({ path: `${p}.id`, message: 'required identifier' });
    else if (ids.has('limit:' + l.id)) errors.push({ path: `${p}.id`, message: `duplicate limit id "${l.id}"` });
    else ids.add('limit:' + l.id);
    checkGlobList(l.clients, `${p}.clients`, errors);
    checkGlobList(l.servers, `${p}.servers`, errors);
    checkGlobList(l.tools, `${p}.tools`, errors);
    if (l.per !== undefined && !['client', 'global'].includes(l.per)) errors.push({ path: `${p}.per`, message: 'must be "client" or "global"' });
    if (l.rate === undefined && l.concurrency === undefined) errors.push({ path: p, message: 'needs "rate" and/or "concurrency"' });
    if (l.rate !== undefined) {
      if (!isObj(l.rate)) errors.push({ path: `${p}.rate`, message: 'must be {"max": n, "windowSeconds": s}' });
      else {
        checkKeys(l.rate, ['max', 'windowSeconds'], `${p}.rate`, errors);
        checkPositiveInt(l.rate.max, `${p}.rate.max`, errors);
        checkPositiveInt(l.rate.windowSeconds, `${p}.rate.windowSeconds`, errors, { max: 86400 });
        if (l.rate.max === undefined || l.rate.windowSeconds === undefined) errors.push({ path: `${p}.rate`, message: 'needs both max and windowSeconds' });
      }
    }
    checkPositiveInt(l.concurrency, `${p}.concurrency`, errors, { max: 10000 });
  });
  return errors;
}

/** Validate and freeze a policy into the runtime form. Throws PolicyError. */
export function compilePolicy(doc, { knownClients, knownServers } = {}) {
  const errors = validatePolicy(doc);
  // Cross-reference warnings are errors: a rule naming a client or server that does not
  // exist is almost always a typo that would silently never match.
  if (errors.length === 0) {
    const checkRefs = (list, known, path, kind) => {
      if (!list || !known) return;
      for (const g of list) {
        if (!/[*?]/.test(g) && !known.includes(g)) errors.push({ path, message: `unknown ${kind} "${g}" (configured: ${known.join(', ') || 'none'})` });
      }
    };
    doc.rules.forEach((r, i) => {
      checkRefs(r.clients, knownClients, `$.rules[${i}].clients`, 'client');
      checkRefs(r.servers, knownServers, `$.rules[${i}].servers`, 'server');
    });
    (doc.limits || []).forEach((l, i) => {
      checkRefs(l.clients, knownClients, `$.limits[${i}].clients`, 'client');
      checkRefs(l.servers, knownServers, `$.limits[${i}].servers`, 'server');
    });
  }
  if (errors.length) throw new PolicyError(errors);
  const copy = JSON.parse(JSON.stringify(doc));
  return Object.freeze({
    doc: copy,
    name: copy.name,
    version: digest(copy),
    default: copy.default || 'deny',
    hideDeniedTools: copy.hideDeniedTools !== false,
    toolChanges: { onNew: 'trust', onChange: 'quarantine', ...(copy.toolChanges || {}) },
    approvals: { ...DEFAULT_APPROVALS, ...(copy.approvals || {}) },
    rules: copy.rules,
    limits: copy.limits || [],
  });
}

// ---------------------------------------------------------------- evaluation

function typeOfJson(v) {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'array';
  if (typeof v === 'number') return Number.isInteger(v) ? 'integer' : 'number';
  return typeof v;
}

function getPath(obj, path) {
  let cur = obj;
  for (const part of path.split('.')) {
    if (!isObj(cur) || !Object.prototype.hasOwnProperty.call(cur, part)) return { present: false };
    cur = cur[part];
  }
  return { present: true, value: cur };
}

/** Normalise a path argument the way a POSIX file server would see it. */
function normalisePath(p) {
  if (p.includes('\0')) return null;
  const n = posix.normalize(p.startsWith('/') ? p : '/' + p);
  return n.length > 1 && n.endsWith('/') ? n.slice(0, -1) : n;
}

/**
 * Evaluate one constraint. Returns {result: true|false|'unknown', why}.
 * 'unknown' means the value had the wrong type for the operator, so the constraint
 * could not be evaluated. Allow rules treat unknown as "no match"; deny and approve
 * rules treat it as "match" (fail closed).
 */
export function evalConstraint(constraint, found) {
  const reasons = [];
  let unknown = false;
  const v = found.value;
  for (const [op, expected] of Object.entries(constraint)) {
    if (op === 'present') {
      if (found.present !== expected) return { result: false, why: expected ? 'argument is missing' : 'argument is present' };
      continue;
    }
    if (!found.present) return { result: false, why: 'argument is missing' };
    const t = typeOfJson(v);
    const needString = ['glob', 'notGlob', 'pattern', 'notPattern', 'pathWithin'].includes(op);
    const needLength = ['minLength', 'maxLength'].includes(op);
    const needNumber = ['min', 'max'].includes(op);
    if ((needString && t !== 'string') || (needLength && t !== 'string' && t !== 'array')
      || (needNumber && t !== 'number' && t !== 'integer') || (op === 'maxItems' && t !== 'array')) {
      unknown = true;
      reasons.push(`${op}: value is ${t}, cannot evaluate`);
      continue;
    }
    let ok;
    switch (op) {
      case 'equals': ok = JSON.stringify(v) === JSON.stringify(expected); break;
      case 'oneOf': ok = expected.some((e) => JSON.stringify(e) === JSON.stringify(v)); break;
      case 'notOneOf': ok = !expected.some((e) => JSON.stringify(e) === JSON.stringify(v)); break;
      case 'glob': ok = globMatch(expected, v); break;
      case 'notGlob': ok = !globMatch(expected, v); break;
      case 'pattern': ok = new RegExp(`^(?:${expected})$`, 'u').test(v); break;
      case 'notPattern': ok = !new RegExp(`^(?:${expected})$`, 'u').test(v); break;
      case 'minLength': ok = v.length >= expected; break;
      case 'maxLength': ok = v.length <= expected; break;
      case 'maxItems': ok = v.length <= expected; break;
      case 'min': ok = v >= expected; break;
      case 'max': ok = v <= expected; break;
      case 'type': ok = t === expected || (expected === 'number' && t === 'integer'); break;
      case 'pathWithin': {
        const n = normalisePath(v);
        const root = normalisePath(expected);
        ok = n !== null && (n === root || n.startsWith(root === '/' ? '/' : root + '/'));
        break;
      }
      default: ok = false;
    }
    if (!ok) return { result: false, why: `${op} ${JSON.stringify(expected)} not satisfied by ${JSON.stringify(v)?.slice(0, 80)}` };
  }
  if (unknown) return { result: 'unknown', why: reasons.join('; ') };
  return { result: true, why: `satisfies ${Object.entries(constraint).map(([op, e]) => `${op} ${JSON.stringify(e)}`).join(', ')}` };
}

function inScope(rule, { clientId, server, tool }) {
  if (rule.clients && !anyGlob(rule.clients, clientId)) return `client "${clientId}" not in ${JSON.stringify(rule.clients)}`;
  if (!anyGlob(rule.servers, server)) return `server "${server}" not in ${JSON.stringify(rule.servers)}`;
  if (!anyGlob(rule.tools, tool)) return `tool "${tool}" not in ${JSON.stringify(rule.tools)}`;
  return null;
}

/**
 * Evaluate a call against the policy rules.
 * @returns {{effect:'allow'|'deny'|'approve', ruleId:string|null, reason:string, trace:object[], approval?:object}}
 */
export function evaluate(policy, call) {
  const trace = [];
  const matched = { deny: [], approve: [], allow: [] };
  for (const rule of policy.rules) {
    const outOfScope = inScope(rule, call);
    if (outOfScope) { trace.push({ rule: rule.id, effect: rule.effect, matched: false, why: outOfScope }); continue; }
    let match = true;
    const details = [];
    for (const [path, c] of Object.entries(rule.args || {})) {
      const r = evalConstraint(c, getPath(call.args || {}, path));
      if (r.result === 'unknown') {
        details.push(`${path}: ${r.why}`);
        if (rule.effect === 'allow') { match = false; break; }
        details.push(`${path}: treated as matching because this is a ${rule.effect} rule (fail closed)`);
        continue;
      }
      if (r.result === false) { match = false; details.push(`${path}: ${r.why}`); break; }
      details.push(`${path}: ${r.why}`);
    }
    trace.push({ rule: rule.id, effect: rule.effect, matched: match, why: details.join('; ') || 'scope matched, no argument constraints' });
    if (match) matched[rule.effect].push(rule);
  }
  for (const effect of ['deny', 'approve', 'allow']) {
    if (matched[effect].length) {
      const rule = matched[effect][0];
      const others = matched[effect].length - 1;
      return {
        effect,
        ruleId: rule.id,
        reason: (rule.description || `matched ${effect} rule "${rule.id}"`) + (others ? ` (+${others} more ${effect} rule${others > 1 ? 's' : ''})` : ''),
        precedence: effect === 'allow' ? 'allow (no deny or approve rule matched)' : effect === 'approve' ? 'approve (no deny rule matched; outranks allow)' : 'deny (outranks approve and allow)',
        trace,
        approval: effect === 'approve' ? {
          approvers: rule.approval?.approvers || ['*'],
          uses: rule.approval?.uses ?? policy.approvals.grantUses,
          grantTtlSeconds: rule.approval?.grantTtlSeconds ?? policy.approvals.grantTtlSeconds,
        } : undefined,
      };
    }
  }
  return {
    effect: policy.default,
    ruleId: null,
    reason: `no rule matched; policy default is "${policy.default}"`,
    precedence: 'default',
    trace,
    approval: policy.default === 'approve' ? { approvers: ['*'], uses: policy.approvals.grantUses, grantTtlSeconds: policy.approvals.grantTtlSeconds } : undefined,
  };
}

/**
 * Could this client ever be allowed to call this tool (ignoring arguments)?
 * Used to hide tools from tools/list that the policy denies outright.
 */
export function toolVisible(policy, { clientId, server, tool }) {
  if (!policy.hideDeniedTools) return true;
  let reachable = policy.default !== 'deny';
  for (const rule of policy.rules) {
    if (inScope(rule, { clientId, server, tool })) continue;
    if (rule.effect === 'deny' && !rule.args) return false; // unconditional deny
    if (rule.effect !== 'deny') reachable = true;
  }
  return reachable;
}

export function limitApplies(limit, { clientId, server, tool }) {
  if (limit.clients && !anyGlob(limit.clients, clientId)) return false;
  if (limit.servers && !anyGlob(limit.servers, server)) return false;
  if (limit.tools && !anyGlob(limit.tools, tool)) return false;
  return true;
}
