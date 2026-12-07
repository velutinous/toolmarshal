// Request-rate (sliding window) and concurrency limits.
// State is in-memory and per gateway process; it resets on restart and is not shared
// between replicas (documented limitation).
import { limitApplies } from './policy.js';

export class Limiter {
  constructor(now = () => Date.now()) {
    this.now = now;
    /** @type {Map<string, number[]>} */
    this.windows = new Map();
    /** @type {Map<string, number>} */
    this.inflight = new Map();
  }

  key(limit, clientId) {
    return limit.per === 'global' ? `${limit.id}|*` : `${limit.id}|${clientId}`;
  }

  /**
   * Check every limit that applies and, if all pass, reserve a slot in each.
   * Returns {ok:true, release()} or {ok:false, limitId, reason}.
   */
  acquire(policy, call) {
    const applicable = policy.limits.filter((l) => limitApplies(l, call));
    const t = this.now();
    for (const l of applicable) {
      const k = this.key(l, call.clientId);
      if (l.rate) {
        const w = (this.windows.get(k) || []).filter((ts) => ts > t - l.rate.windowSeconds * 1000);
        this.windows.set(k, w);
        if (w.length >= l.rate.max) {
          const retry = Math.ceil((w[0] + l.rate.windowSeconds * 1000 - t) / 1000);
          return { ok: false, limitId: l.id, reason: `rate limit "${l.id}" reached: ${l.rate.max} calls per ${l.rate.windowSeconds}s${l.per === 'global' ? ' (all clients)' : ''}; retry in ~${retry}s` };
        }
      }
      if (l.concurrency && (this.inflight.get(k) || 0) >= l.concurrency) {
        return { ok: false, limitId: l.id, reason: `concurrency limit "${l.id}" reached: at most ${l.concurrency} call(s) in flight${l.per === 'global' ? ' (all clients)' : ''}` };
      }
    }
    const held = [];
    for (const l of applicable) {
      const k = this.key(l, call.clientId);
      if (l.rate) this.windows.get(k).push(t);
      if (l.concurrency) { this.inflight.set(k, (this.inflight.get(k) || 0) + 1); held.push(k); }
    }
    let released = false;
    return {
      ok: true,
      release: () => {
        if (released) return;
        released = true;
        for (const k of held) this.inflight.set(k, Math.max(0, (this.inflight.get(k) || 1) - 1));
      },
    };
  }

  snapshot() {
    return { inflight: Object.fromEntries([...this.inflight].filter(([, v]) => v > 0)) };
  }
}
