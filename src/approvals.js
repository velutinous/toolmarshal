// Human approvals.
//
// An approval request is bound to a digest of exactly:
//   client id, server id, tool name, full arguments, policy version, tool fingerprint.
// An approval creates a *grant* for that digest with a bounded number of uses and an
// expiry. A call can only consume a grant whose digest is identical, so a replayed call
// beyond the allowed uses, a call with any argument changed, a call made after a policy
// reload, or a call to a tool whose definition changed, all need a fresh approval.
//
// State is in memory on purpose: a restart drops every pending request and grant, which
// fails closed (the agent must ask again).
import { EventEmitter } from 'node:events';
import { digest, randomId } from './canonical.js';
import { anyGlob } from './glob.js';

export function approvalBinding({ clientId, server, tool, args, policyVersion, toolFingerprint }) {
  return digest({ clientId, server, tool, args: args ?? {}, policyVersion, toolFingerprint });
}

export class ApprovalError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

export class Approvals extends EventEmitter {
  constructor({ now = () => Date.now() } = {}) {
    super();
    this.now = now;
    /** @type {Map<string, object>} */
    this.requests = new Map();
    /** @type {Map<string, object>} binding -> grant */
    this.grants = new Map();
    this.waiters = new Map(); // id -> Set<resolve>
  }

  sweep() {
    const t = this.now();
    for (const r of this.requests.values()) {
      if (r.status === 'pending' && r.expiresAt <= t) this.#finish(r, 'expired', { by: 'system', note: 'no decision before the request expired' });
    }
    for (const [b, g] of this.grants) {
      if (g.status === 'active' && g.expiresAt <= t) { g.status = 'expired'; this.emit('grant', g); }
      if (g.status !== 'active' && g.expiresAt + 3600_000 < t) this.grants.delete(b);
    }
    // keep a bounded history of resolved requests
    if (this.requests.size > 2000) {
      for (const [id, r] of this.requests) {
        if (r.status !== 'pending') this.requests.delete(id);
        if (this.requests.size <= 1500) break;
      }
    }
  }

  /** Try to use an existing grant. Returns the grant (after decrement) or null. */
  consume(binding) {
    this.sweep();
    const g = this.grants.get(binding);
    if (!g || g.status !== 'active') return null;
    g.usesLeft -= 1;
    g.usedAt.push(new Date(this.now()).toISOString());
    if (g.usesLeft <= 0) g.status = 'exhausted';
    this.emit('grant', g);
    return g;
  }

  /** Explain why no grant applies, for the audit trail. */
  explainMiss({ clientId, server, tool, binding }) {
    const g = this.grants.get(binding);
    if (g?.status === 'exhausted') return `approval ${g.requestId} was already used ${g.uses} time(s); a replay needs a new approval`;
    if (g?.status === 'expired') return `approval ${g.requestId} expired`;
    if (g?.status === 'invalidated') return `approval ${g.requestId} was invalidated: ${g.invalidReason}`;
    for (const other of this.grants.values()) {
      if (other.clientId === clientId && other.server === server && other.tool === tool && other.status === 'active') {
        return `an approval exists for ${server}/${tool} (${other.requestId}) but for different arguments, policy version or tool definition`;
      }
    }
    return null;
  }

  /** Find or create a pending request for this exact binding. */
  request(params) {
    this.sweep();
    for (const r of this.requests.values()) {
      if (r.status === 'pending' && r.binding === params.binding) return { request: r, created: false };
    }
    const t = this.now();
    const r = {
      id: randomId('apr'),
      binding: params.binding,
      clientId: params.clientId,
      server: params.server,
      tool: params.tool,
      args: params.argsRedacted,
      policyVersion: params.policyVersion,
      toolFingerprint: params.toolFingerprint,
      ruleId: params.ruleId,
      reason: params.reason,
      approvers: params.approval.approvers,
      uses: params.approval.uses,
      grantTtlSeconds: params.approval.grantTtlSeconds,
      createdAt: t,
      expiresAt: t + params.requestTtlSeconds * 1000,
      status: 'pending',
      waiting: 0,
      callIds: [params.callId],
    };
    this.requests.set(r.id, r);
    this.emit('request', r);
    return { request: r, created: true };
  }

  /**
   * Wait for a decision. Resolves with the request's final status, 'timeout', or
   * 'cancelled' when the caller's signal aborts.
   */
  wait(id, ms, signal) {
    const r = this.requests.get(id);
    if (!r) return Promise.resolve('missing');
    if (r.status !== 'pending') return Promise.resolve(r.status);
    if (ms <= 0) return Promise.resolve('timeout');
    r.waiting += 1;
    this.emit('request', r);
    return new Promise((resolve) => {
      let done = false;
      const finish = (status) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        signal?.removeEventListener('abort', onAbort);
        this.waiters.get(id)?.delete(finish);
        r.waiting = Math.max(0, r.waiting - 1);
        resolve(status);
      };
      const onAbort = () => {
        finish('cancelled');
        // The agent gave up on this exact call. If nobody else is waiting, the request
        // is withdrawn so an approver cannot approve something no one asked for anymore.
        if (r.status === 'pending' && r.waiting === 0) this.#finish(r, 'cancelled', { by: r.clientId, note: 'the client cancelled the call while it waited for approval' });
      };
      const timer = setTimeout(() => { this.sweep(); finish(r.status === 'pending' ? 'timeout' : r.status); }, Math.min(ms, Math.max(0, r.expiresAt - this.now())));
      if (!this.waiters.has(id)) this.waiters.set(id, new Set());
      this.waiters.get(id).add(finish);
      if (signal?.aborted) onAbort(); else signal?.addEventListener('abort', onAbort, { once: true });
    });
  }

  /**
   * Record an approver's decision.
   * @param {{approve:boolean, approver:string, binding:string, note?:string}} d
   * The caller must echo the binding digest it displayed, so an approver can only
   * approve the exact request they reviewed.
   */
  decide(id, { approve, approver, binding, note }) {
    this.sweep();
    const r = this.requests.get(id);
    if (!r) throw new ApprovalError('not_found', `approval request ${id} not found (it may have been cleared by a restart)`);
    if (r.status !== 'pending') throw new ApprovalError('not_pending', `approval request ${id} is already ${r.status}`);
    if (binding !== r.binding) throw new ApprovalError('binding_mismatch', 'the request you reviewed does not match this approval request; reload and review again');
    if (!anyGlob(r.approvers, approver)) throw new ApprovalError('not_allowed', `"${approver}" is not an allowed approver for this rule (allowed: ${r.approvers.join(', ')})`);
    if (approver === r.clientId) throw new ApprovalError('not_allowed', 'a client cannot approve its own request');
    if (approve) {
      const t = this.now();
      const grant = {
        requestId: r.id, binding: r.binding, clientId: r.clientId, server: r.server, tool: r.tool,
        uses: r.uses, usesLeft: r.uses, usedAt: [], createdAt: t, expiresAt: t + r.grantTtlSeconds * 1000,
        status: 'active', approvedBy: approver,
      };
      this.grants.set(r.binding, grant);
      this.#finish(r, 'approved', { by: approver, note });
      this.emit('grant', grant);
    } else {
      this.#finish(r, 'denied', { by: approver, note });
    }
    return r;
  }

  /** Invalidate pending requests and grants that match a predicate (policy reload, tool change). */
  invalidate(predicate, reason) {
    let n = 0;
    for (const r of this.requests.values()) {
      if (r.status === 'pending' && predicate(r)) { this.#finish(r, 'invalidated', { by: 'system', note: reason }); n++; }
    }
    for (const g of this.grants.values()) {
      if (g.status === 'active' && predicate(g)) { g.status = 'invalidated'; g.invalidReason = reason; this.emit('grant', g); n++; }
    }
    return n;
  }

  #finish(r, status, { by, note }) {
    r.status = status;
    r.decidedBy = by;
    r.decidedAt = this.now();
    r.note = note || null;
    this.emit('request', r);
    this.emit('resolved', r);
    for (const w of [...(this.waiters.get(r.id) || [])]) w(status);
    this.waiters.delete(r.id);
  }

  list() {
    this.sweep();
    const pub = (r) => ({ ...r, createdAt: iso(r.createdAt), expiresAt: iso(r.expiresAt), decidedAt: r.decidedAt ? iso(r.decidedAt) : null });
    return {
      pending: [...this.requests.values()].filter((r) => r.status === 'pending').map(pub),
      recent: [...this.requests.values()].filter((r) => r.status !== 'pending').slice(-50).reverse().map(pub),
      grants: [...this.grants.values()].map((g) => ({ ...g, createdAt: iso(g.createdAt), expiresAt: iso(g.expiresAt) })),
    };
  }
}

function iso(t) { return new Date(t).toISOString(); }
