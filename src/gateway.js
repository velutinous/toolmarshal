// The gateway core: catalogue of upstream tools, the decision pipeline for every call,
// approvals, tool-definition tracking and the audit trail. Transport-independent: the
// HTTP front end (server.js) and the tests drive it through listTools() / callTool().
import { EventEmitter } from 'node:events';
import { readFileSync, writeFileSync, renameSync, watch } from 'node:fs';
import { join } from 'node:path';
import AjvModule from 'ajv';
import Ajv2020Module from 'ajv/dist/2020.js';
import addFormatsModule from 'ajv-formats';
import { Store } from './store.js';
import { Redactor } from './redact.js';
import { compilePolicy, evaluate, toolVisible, limitApplies, PolicyError } from './policy.js';
import { Limiter } from './limits.js';
import { Approvals, approvalBinding, ApprovalError } from './approvals.js';
import { fingerprintTool, diffJson, summariseDiff } from './fingerprint.js';
import { Upstream, UpstreamUnavailable } from './upstream.js';
import { credentialProfileFor } from './config.js';
import { randomId, sha256 } from './canonical.js';

const Ajv = AjvModule.default || AjvModule;
const Ajv2020 = Ajv2020Module.default || Ajv2020Module;
const addFormats = addFormatsModule.default || addFormatsModule;
export const SEP = '__';

export class Gateway extends EventEmitter {
  constructor(config, { store, now } = {}) {
    super();
    this.setMaxListeners(100);
    this.config = config;
    this.redactor = new Redactor();
    for (const s of config.secrets) this.redactor.addSecret(s.value, s.label);
    this.store = store || new Store(join(config.dataDir, 'toolmarshal.db'), { auditKey: config.auditKey });
    this.limiter = new Limiter(now);
    this.approvals = new Approvals({ now });
    this.upstreams = new Map();
    this.policy = null;
    this.policyError = null;
    this.validators = new Map();
    this.ajv7 = new Ajv({ strict: false, allErrors: true, validateSchema: false });
    this.ajv2020 = new Ajv2020({ strict: false, allErrors: true, validateSchema: false });
    addFormats(this.ajv7);
    addFormats(this.ajv2020);
    this.recent = [];
    this.startedAt = new Date().toISOString();
    this.approvals.on('request', (r) => this.emit('approval', publicRequest(r)));
    this.approvals.on('resolved', (r) => {
      this.#audit({
        kind: 'approval', callId: r.callIds[0], clientId: r.clientId, server: r.server, tool: r.tool,
        decision: r.status, reason: r.note || `approval request ${r.id} ${r.status}`, policyVersion: r.policyVersion,
        toolFingerprint: r.toolFingerprint, detail: { approvalId: r.id, by: r.decidedBy, binding: r.binding },
      });
    });
  }

  // ------------------------------------------------------------------ lifecycle

  async start() {
    this.loadPolicyFile('startup');
    if (!this.policy) throw this.policyError;
    for (const server of Object.values(this.config.servers)) {
      for (const profile of Object.keys(server.credentialProfiles)) {
        const up = new Upstream(server, profile);
        this.upstreams.set(up.key, up);
        up.on('status', (status) => {
          this.#audit({ kind: 'upstream', server: server.id, outcome: status, reason: up.lastError || `upstream ${up.key} is ${status}`, detail: { profile } });
          this.emit('upstream', up.info());
        });
        if (profile === 'default') up.on('tools', ({ tools, reason }) => this.#trackTools(server.id, tools, reason));
      }
    }
    await Promise.all([...this.upstreams.values()].map((u) => u.start()));
    this.#watchPolicy();
    this.#audit({ kind: 'system', reason: 'gateway started', policyVersion: this.policy.version, detail: { servers: Object.keys(this.config.servers) } });
  }

  async close() {
    this.closed = true;
    this.policyWatcher?.close();
    clearInterval(this.policyPoll);
    await Promise.all([...this.upstreams.values()].map((u) => u.close()));
    this.store.close();
  }

  // ------------------------------------------------------------------ policy

  #compile(doc) {
    return compilePolicy(doc, { knownClients: Object.keys(this.config.clients), knownServers: Object.keys(this.config.servers) });
  }

  loadPolicyFile(source = 'file') {
    let text;
    let doc;
    try {
      text = readFileSync(this.config.policyFile, 'utf8');
      doc = JSON.parse(text);
    } catch (e) {
      return this.#rejectPolicy(new PolicyError([{ path: this.config.policyFile, message: e.message }]), source);
    }
    this.policyFileHash = sha256(text);
    return this.applyPolicyDoc(doc, source);
  }

  applyPolicyDoc(doc, source, by = 'file') {
    let next;
    try { next = this.#compile(doc); } catch (e) { return this.#rejectPolicy(e, source); }
    const prev = this.policy;
    this.policy = next;
    this.policyError = null;
    this.store.recordPolicyVersion(next, source);
    if (!prev || prev.version !== next.version) {
      const n = prev ? this.approvals.invalidate(() => true, `policy changed from ${short(prev.version)} to ${short(next.version)}`) : 0;
      this.#audit({
        kind: 'policy', decision: 'loaded', policyVersion: next.version, reason: `policy "${next.name}" ${prev ? 'reloaded' : 'loaded'} (${source})`,
        detail: { previous: prev?.version || null, by, invalidatedApprovals: n, rules: next.rules.length, limits: next.limits.length },
      });
      this.emit('policy', this.policyInfo());
      this.emit('tools-changed');
    }
    return { ok: true, version: next.version };
  }

  #rejectPolicy(err, source) {
    const errors = err.errors || [{ path: '$', message: err.message }];
    this.policyError = err;
    if (this.policy && this.config.onInvalidReload === 'deny-all') {
      this.policy = null;
      this.approvals.invalidate(() => true, 'policy became invalid; all calls are denied until it is fixed');
    }
    this.#audit({ kind: 'policy', decision: 'rejected', reason: `policy ${source} rejected: ${errors.length} error(s)`, detail: { errors: errors.slice(0, 20), mode: this.config.onInvalidReload } });
    this.emit('policy', this.policyInfo());
    return { ok: false, errors };
  }

  /** Validate (and optionally save + apply) a policy edited in the dashboard. */
  savePolicy(doc, by) {
    try { this.#compile(doc); } catch (e) { return { ok: false, errors: e.errors || [{ path: '$', message: e.message }] }; }
    const text = JSON.stringify(doc, null, 2) + '\n';
    const tmp = this.config.policyFile + '.tmp-' + process.pid;
    writeFileSync(tmp, text, { mode: 0o640 });
    renameSync(tmp, this.config.policyFile);
    this.policyFileHash = sha256(text);
    return this.applyPolicyDoc(doc, 'dashboard', by);
  }

  validatePolicyDoc(doc) {
    try { const p = this.#compile(doc); return { ok: true, version: p.version, errors: [] }; } catch (e) { return { ok: false, errors: e.errors || [{ path: '$', message: e.message }] }; }
  }

  #watchPolicy() {
    const check = () => {
      if (this.closed) return;
      let text;
      try { text = readFileSync(this.config.policyFile, 'utf8'); } catch { return; }
      if (sha256(text) !== this.policyFileHash) this.loadPolicyFile('file change');
    };
    let t;
    try {
      this.policyWatcher = watch(this.config.policyFile, () => { clearTimeout(t); t = setTimeout(check, 150); });
      this.policyWatcher.on('error', () => {});
    } catch { /* polling below still works */ }
    this.policyPoll = setInterval(check, 2000);
    this.policyPoll.unref?.();
  }

  policyInfo() {
    return {
      name: this.policy?.name || null, version: this.policy?.version || null,
      error: this.policyError ? (this.policyError.errors || [{ path: '$', message: this.policyError.message }]) : null,
      mode: this.config.onInvalidReload, file: this.config.policyFile,
      document: this.policy?.doc || null,
    };
  }

  // ------------------------------------------------------------------ tool definitions

  #trackTools(serverId, tools, reason) {
    const seen = new Set();
    let changed = false;
    const policy = this.policy;
    for (const tool of tools) {
      if (!tool || typeof tool.name !== 'string') continue;
      seen.add(tool.name);
      const fp = fingerprintTool(tool);
      this.store.saveDefinition(serverId, tool.name, fp, tool);
      const state = this.store.getToolState(serverId, tool.name);
      if (!state) {
        const trust = (policy?.toolChanges.onNew || 'trust') === 'trust';
        this.store.upsertToolState(serverId, tool.name, {
          current_fp: fp, trusted_fp: trust ? fp : null, trusted_by: trust ? 'trust-on-first-use' : null, trusted_at: trust ? new Date().toISOString() : null,
        });
        this.#recordChange({ server: serverId, tool: tool.name, change: 'added', afterFp: fp, diff: [], summary: 'first seen', status: trust ? 'trusted-on-first-use' : 'needs-review' }, reason);
        changed = true;
        continue;
      }
      if (state.current_fp === fp && !state.removed) continue;
      const before = state.current_fp ? this.store.getDefinition(state.current_fp) : null;
      const diff = before ? diffJson(before, tool) : [];
      const autoTrust = (policy?.toolChanges.onChange || 'quarantine') === 'trust' || fp === state.trusted_fp;
      this.store.upsertToolState(serverId, tool.name, {
        current_fp: fp, removed: 0,
        ...(autoTrust ? { trusted_fp: fp, trusted_by: fp === state.trusted_fp ? state.trusted_by : 'policy:onChange=trust', trusted_at: new Date().toISOString() } : {}),
      });
      if (state.current_fp !== fp) {
        this.#recordChange({
          server: serverId, tool: tool.name, change: state.removed ? 'restored' : 'changed', beforeFp: state.current_fp, afterFp: fp, diff,
          summary: summariseDiff(diff), status: autoTrust ? (fp === state.trusted_fp ? 'reverted-to-trusted' : 'auto-trusted') : 'needs-review',
        }, reason);
        const n = this.approvals.invalidate((r) => r.server === serverId && r.tool === tool.name, `tool definition of ${serverId}/${tool.name} changed`);
        if (n) this.#audit({ kind: 'approval', server: serverId, tool: tool.name, decision: 'invalidated', reason: `${n} approval(s) invalidated because the tool definition changed` });
      }
      changed = true;
    }
    for (const st of this.store.listToolStates(serverId)) {
      if (!st.removed && !seen.has(st.tool)) {
        this.store.upsertToolState(serverId, st.tool, { removed: 1 });
        this.#recordChange({ server: serverId, tool: st.tool, change: 'removed', beforeFp: st.current_fp, diff: [], summary: 'no longer listed by the server', status: 'info' }, reason);
        this.approvals.invalidate((r) => r.server === serverId && r.tool === st.tool, `tool ${serverId}/${st.tool} was removed`);
        changed = true;
      }
    }
    if (changed) this.emit('tools-changed');
  }

  #recordChange(c, reason) {
    const id = this.store.addToolChange(c);
    this.#audit({
      kind: 'tool_change', server: c.server, tool: c.tool, decision: c.status, toolFingerprint: c.afterFp || c.beforeFp,
      reason: `${c.change}: ${c.summary}`, detail: { changeId: id, change: c.change, before: c.beforeFp || null, after: c.afterFp || null, trigger: reason, paths: c.diff.slice(0, 20).map((d) => `${d.path} ${d.change}`) },
    });
    this.emit('tool-change', { id, ...c });
  }

  /** Admin accepts the current definition of a tool (after reviewing the diff). */
  trustTool(serverId, toolName, fingerprint, by) {
    const st = this.store.getToolState(serverId, toolName);
    if (!st) throw new ApprovalError('not_found', `unknown tool ${serverId}/${toolName}`);
    if (st.current_fp !== fingerprint) throw new ApprovalError('binding_mismatch', 'the definition changed again since you reviewed it; review the latest diff');
    this.store.upsertToolState(serverId, toolName, { trusted_fp: fingerprint, trusted_by: by, trusted_at: new Date().toISOString() });
    this.store.markChangesReviewed(serverId, toolName, fingerprint, by);
    this.#audit({ kind: 'tool_change', server: serverId, tool: toolName, decision: 'trusted', toolFingerprint: fingerprint, reason: `definition accepted by ${by}`, detail: { by } });
    this.emit('tools-changed');
    return this.store.getToolState(serverId, toolName);
  }

  /** Every tool of every server with its trust state (dashboard). */
  catalogue() {
    const out = [];
    for (const server of Object.values(this.config.servers)) {
      const up = this.upstreams.get(`${server.id}#default`);
      const live = new Map((up?.tools || []).map((t) => [t.name, t]));
      for (const st of this.store.listToolStates(server.id)) {
        const def = live.get(st.tool) || this.store.getDefinition(st.current_fp);
        out.push({
          server: server.id, tool: st.tool, exposedAs: `${server.id}${SEP}${st.tool}`, description: def?.description || '',
          annotations: def?.annotations || null, inputSchema: def?.inputSchema || null,
          currentFingerprint: st.current_fp, trustedFingerprint: st.trusted_fp, trustedBy: st.trusted_by,
          state: st.removed ? 'removed' : st.current_fp === st.trusted_fp ? 'trusted' : 'quarantined',
          firstSeen: st.first_seen, lastSeen: st.last_seen,
        });
      }
    }
    return out;
  }

  upstreamInfo() {
    return [...this.upstreams.values()].map((u) => u.info());
  }

  // ------------------------------------------------------------------ MCP surface

  /** tools/list for an authenticated client. */
  listTools(clientId) {
    const out = [];
    const policy = this.policy;
    if (!policy) return out;
    for (const server of Object.values(this.config.servers)) {
      const up = this.upstreams.get(`${server.id}#default`);
      for (const tool of up?.tools || []) {
        const st = this.store.getToolState(server.id, tool.name);
        if (!st || st.removed || st.trusted_fp !== fingerprintTool(tool)) continue; // quarantined
        if (!toolVisible(policy, { clientId, server: server.id, tool: tool.name })) continue;
        out.push({ ...tool, name: `${server.id}${SEP}${tool.name}` });
      }
    }
    return out;
  }

  #resolveName(name) {
    const i = typeof name === 'string' ? name.indexOf(SEP) : -1;
    if (i <= 0) return null;
    const server = name.slice(0, i);
    const tool = name.slice(i + SEP.length);
    if (!this.config.servers[server] || !tool) return null;
    return { server, tool };
  }

  #validator(fp, schema) {
    let v = this.validators.get(fp);
    if (v) return v;
    const draft7 = typeof schema?.$schema === 'string' && /draft-0[4-7]/.test(schema.$schema);
    const ajv = draft7 ? this.ajv7 : this.ajv2020;
    const { $schema, ...rest } = schema || {};
    v = ajv.compile(rest);
    this.validators.set(fp, v);
    if (this.validators.size > 500) this.validators.delete(this.validators.keys().next().value);
    return v;
  }

  /**
   * Run the decision pipeline. Pure apart from reading state: no audit, no limits taken,
   * no approvals created. Used by callTool() and by the simulator.
   */
  decide({ clientId, server, tool, args }, { policy = this.policy } = {}) {
    const stages = [];
    const out = (decision, stage, reason, extra = {}) => ({ decision, stage, reason, stages, ...extra });
    if (!this.config.clients[clientId]) {
      stages.push({ stage: 'identity', ok: false, detail: `"${clientId}" is not a configured client` });
      return out('deny', 'identity', `unknown client "${clientId}"`);
    }
    stages.push({ stage: 'identity', ok: true, detail: `authenticated client "${clientId}"` });
    if (!policy) {
      stages.push({ stage: 'policy', ok: false, detail: 'no valid policy is loaded' });
      return out('deny', 'policy', 'no valid policy is loaded; failing closed');
    }
    if (!this.config.servers[server]) {
      stages.push({ stage: 'tool', ok: false, detail: `unknown server "${server}"` });
      return out('deny', 'tool', `unknown server "${server}"`);
    }
    const profile = credentialProfileFor(this.config.servers[server], clientId);
    const up = this.upstreams.get(`${server}#${profile}`) || this.upstreams.get(`${server}#default`);
    const def = (up?.tools || []).find((t) => t.name === tool) || this.upstreams.get(`${server}#default`)?.tools.find((t) => t.name === tool);
    const st = this.store.getToolState(server, tool);
    // Offline (CLI simulation, upstream never connected): fall back to the last seen definition.
    const defFinal = def || (st && !up?.tools.length ? this.store.getDefinition(st.current_fp) : null);
    if (!defFinal || !st || st.removed) {
      stages.push({ stage: 'tool', ok: false, detail: `"${tool}" is not currently offered by "${server}"` });
      return out('deny', 'tool', `unknown tool "${server}${SEP}${tool}"`);
    }
    const fp = fingerprintTool(defFinal);
    if (st.trusted_fp !== fp) {
      stages.push({ stage: 'definition', ok: false, detail: st.trusted_fp ? `definition ${short(fp)} differs from the reviewed definition ${short(st.trusted_fp)}` : `new tool ${short(fp)} has not been reviewed` });
      return out('deny', 'definition', st.trusted_fp
        ? 'the tool definition changed since it was reviewed; an administrator must review the change in the ToolMarshal dashboard'
        : 'this tool has not been reviewed yet; an administrator must accept it in the ToolMarshal dashboard', { toolFingerprint: fp });
    }
    stages.push({ stage: 'definition', ok: true, detail: `definition ${short(fp)} matches the reviewed version` });
    let validate;
    try { validate = this.#validator(fp, defFinal.inputSchema); } catch (e) {
      stages.push({ stage: 'arguments', ok: false, detail: `the tool's inputSchema could not be compiled: ${e.message}` });
      return out('deny', 'arguments', 'arguments cannot be validated because the tool input schema is invalid; failing closed', { toolFingerprint: fp });
    }
    if (!validate(args ?? {})) {
      const errs = (validate.errors || []).slice(0, 5).map((e) => `${e.instancePath || '(root)'} ${e.message}`).join('; ');
      stages.push({ stage: 'arguments', ok: false, detail: errs });
      return out('deny', 'arguments', `arguments do not match the tool's input schema: ${errs}`, { toolFingerprint: fp });
    }
    stages.push({ stage: 'arguments', ok: true, detail: 'arguments match the tool input schema' });
    const ev = evaluate(policy, { clientId, server, tool, args: args ?? {} });
    stages.push({ stage: 'policy', ok: ev.effect !== 'deny', detail: `${ev.effect}: ${ev.reason}`, trace: ev.trace, precedence: ev.precedence });
    const limits = policy.limits.filter((l) => limitApplies(l, { clientId, server, tool })).map((l) => l.id);
    if (limits.length) stages.push({ stage: 'limits', ok: true, detail: `applicable limits: ${limits.join(', ')}` });
    const result = out(ev.effect, 'policy', ev.reason, { ruleId: ev.ruleId, trace: ev.trace, approval: ev.approval, toolFingerprint: fp, policyVersion: policy.version, profile });
    if (ev.effect === 'approve') {
      const binding = approvalBinding({ clientId, server, tool, args: args ?? {}, policyVersion: policy.version, toolFingerprint: fp });
      result.binding = binding;
      const g = this.approvals.grants.get(binding);
      stages.push({ stage: 'approval', ok: g?.status === 'active', detail: g?.status === 'active' ? `active approval ${g.requestId} has ${g.usesLeft} use(s) left` : (this.approvals.explainMiss({ clientId, server, tool, binding }) || 'a human approval is required for this exact call') });
    }
    return result;
  }

  /** Dry run for the dashboard / CLI. Optionally against an unsaved policy document. */
  simulate(call, policyDoc) {
    let policy = this.policy;
    if (policyDoc) {
      try { policy = this.#compile(policyDoc); } catch (e) { return { decision: 'invalid-policy', errors: e.errors || [{ path: '$', message: e.message }] }; }
    }
    const d = this.decide(call, { policy });
    return { decision: d.decision, stage: d.stage, reason: d.reason, ruleId: d.ruleId || null, stages: d.stages, policyVersion: policy?.version || null };
  }

  /**
   * tools/call for an authenticated client.
   * @returns {Promise<object>} an MCP CallToolResult
   */
  async callTool({ clientId, claimedClient, name, args, signal, sessionId }) {
    const callId = randomId('call');
    const started = Date.now();
    const target = this.#resolveName(name);
    const redactedArgs = this.config.storeArguments === 'none' ? undefined : this.redactor.scrubValue(args ?? {});
    const base = { callId, clientId, claimedClient, args: redactedArgs, detail: { sessionId: sessionId ? sessionId.slice(0, 8) : null, exposedName: String(name).slice(0, 200) } };
    if (!target) {
      this.#decision({ ...base, decision: 'deny', reason: `unknown tool "${String(name).slice(0, 100)}"`, stage: 'tool' });
      return denied(callId, `unknown tool "${String(name).slice(0, 100)}". Call tools/list to see the tools you may use.`);
    }
    const { server, tool } = target;
    Object.assign(base, { server, tool });
    const d = this.decide({ clientId, server, tool, args });
    Object.assign(base, { ruleId: d.ruleId, policyVersion: d.policyVersion || this.policy?.version, toolFingerprint: d.toolFingerprint });

    if (d.decision === 'deny') {
      this.#decision({ ...base, decision: 'deny', reason: d.reason, stage: d.stage });
      return denied(callId, d.reason);
    }

    // limits apply to allowed calls and to calls that would need approval
    const lim = this.limiter.acquire(this.policy, { clientId, server, tool });
    if (!lim.ok) {
      this.#decision({ ...base, decision: 'deny', reason: lim.reason, stage: 'limits', ruleId: `limit:${lim.limitId}` });
      return denied(callId, lim.reason);
    }
    try {
      let approvalId = null;
      if (d.decision === 'approve') {
        const grant = this.approvals.consume(d.binding);
        if (grant) {
          approvalId = grant.requestId;
        } else {
          const miss = this.approvals.explainMiss({ clientId, server, tool, binding: d.binding });
          const { request, created } = this.approvals.request({
            binding: d.binding, clientId, server, tool, argsRedacted: this.redactor.scrubValue(args ?? {}), policyVersion: d.policyVersion,
            toolFingerprint: d.toolFingerprint, ruleId: d.ruleId, reason: d.reason, approval: d.approval,
            requestTtlSeconds: this.policy.approvals.requestTtlSeconds, callId,
          });
          if (!created) request.callIds.push(callId);
          this.#decision({ ...base, decision: 'pending_approval', reason: `${d.reason}${miss ? `; ${miss}` : ''}`, stage: 'approval', detail: { ...base.detail, approvalId: request.id, binding: d.binding } });
          const status = await this.approvals.wait(request.id, this.policy.approvals.holdSeconds * 1000, signal);
          if (status === 'approved') {
            const g = this.approvals.consume(d.binding);
            if (!g) {
              this.#decision({ ...base, decision: 'deny', reason: `approval ${request.id} was granted but already used by another identical call`, stage: 'approval' });
              return denied(callId, `approval ${request.id} was already used by another identical call; retry to request a new approval`);
            }
            approvalId = g.requestId;
          } else if (status === 'cancelled') {
            this.#outcome({ ...base, outcome: 'cancelled', reason: 'client cancelled while waiting for approval', durationMs: Date.now() - started, detail: { approvalId: request.id } });
            return denied(callId, 'cancelled');
          } else if (status === 'timeout') {
            const mins = Math.max(1, Math.round((request.expiresAt - Date.now()) / 60000));
            this.#outcome({ ...base, outcome: 'approval_pending', reason: `no decision within ${this.policy.approvals.holdSeconds}s; request stays open ~${mins} min`, durationMs: Date.now() - started, detail: { approvalId: request.id } });
            return pending(callId, request.id, mins, miss);
          } else {
            const why = { denied: `an approver denied this call${request.note ? `: ${request.note}` : ''}`, expired: 'the approval request expired without a decision', invalidated: `the approval request was invalidated: ${request.note}`, missing: 'the approval request no longer exists' }[status] || `approval ${status}`;
            this.#outcome({ ...base, outcome: `approval_${status}`, reason: why, durationMs: Date.now() - started, detail: { approvalId: request.id } });
            return denied(callId, why);
          }
        }
      }
      this.#decision({ ...base, decision: 'allow', reason: approvalId ? `approved (${approvalId}); ${d.reason}` : d.reason, stage: 'policy', detail: { ...base.detail, approvalId } });
      return await this.#forward({ ...base, approvalId, profile: d.profile, args, signal, started });
    } finally {
      lim.release();
    }
  }

  async #forward({ profile, args, signal, started, ...base }) {
    const up = this.upstreams.get(`${base.server}#${profile}`);
    try {
      const res = await up.callTool(base.tool, args ?? {}, { signal });
      const scrubbed = this.redactor.scrubKnownValue(res);
      const leaked = JSON.stringify(scrubbed) !== JSON.stringify(res);
      this.#outcome({ ...base, outcome: res.isError ? 'tool_error' : 'ok', reason: leaked ? 'result contained a configured secret, which was redacted before returning it' : null, durationMs: Date.now() - started, detail: { approvalId: base.approvalId, redactedSecretInResult: leaked || undefined } });
      return { ...scrubbed, _meta: { ...(scrubbed._meta || {}), 'toolmarshal/callId': base.callId } };
    } catch (err) {
      const code = err?.code;
      let outcome = 'upstream_error';
      let msg = this.redactor.scrubText(String(err?.message || err));
      if (err instanceof UpstreamUnavailable) outcome = 'upstream_unavailable';
      else if (signal?.aborted) { outcome = 'cancelled'; msg = 'cancelled by the client'; }
      else if (code === -32001) outcome = 'timeout';
      this.#outcome({ ...base, outcome, reason: msg, durationMs: Date.now() - started });
      if (outcome === 'cancelled') return denied(base.callId, 'cancelled');
      return { isError: true, content: [{ type: 'text', text: `ToolMarshal: the call was allowed but the upstream server failed (${outcome}): ${msg}` }], _meta: { 'toolmarshal/callId': base.callId, 'toolmarshal/outcome': outcome } };
    }
  }

  // ------------------------------------------------------------------ audit + events

  #audit(rec) {
    try {
      const row = this.store.audit({ ...rec, reason: rec.reason == null ? null : this.redactor.scrubText(String(rec.reason)), detail: rec.detail === undefined ? undefined : this.redactor.scrubValue(rec.detail) });
      this.emit('audit', row);
      return row;
    } catch (e) {
      // Audit failure must be visible; callers that need fail-closed behaviour check this.
      this.auditError = e.message;
      this.emit('audit-error', e);
      throw e;
    }
  }

  #decision(rec) {
    const row = this.#audit({ kind: 'decision', ...rec, detail: { ...(rec.detail || {}), stage: rec.stage } });
    this.recent.push(row);
    if (this.recent.length > 200) this.recent.shift();
    this.emit('decision', row);
  }

  #outcome(rec) {
    const row = this.#audit({ kind: 'outcome', ...rec, args: undefined });
    this.emit('outcome', row);
  }

  decideApproval(id, { approve, approver, binding, note }) {
    const r = this.approvals.decide(id, { approve, approver, binding, note: note ? this.redactor.scrubText(String(note).slice(0, 500)) : undefined });
    return publicRequest(r);
  }
}

function denied(callId, reason) {
  return {
    isError: true,
    content: [{ type: 'text', text: reason === 'cancelled' ? 'ToolMarshal: the call was cancelled.' : `ToolMarshal denied this call: ${reason}` }],
    _meta: { 'toolmarshal/callId': callId, 'toolmarshal/decision': reason === 'cancelled' ? 'cancelled' : 'deny' },
  };
}

function pending(callId, approvalId, mins, miss) {
  return {
    isError: true,
    content: [{ type: 'text', text: `ToolMarshal: this call needs human approval (request ${approvalId}).${miss ? ` Note: ${miss}.` : ''} Nobody has decided yet. Ask the user to review it in the ToolMarshal dashboard, then retry the identical call (same arguments) within about ${mins} minute(s). A call with different arguments needs its own approval.` }],
    _meta: { 'toolmarshal/callId': callId, 'toolmarshal/decision': 'pending_approval', 'toolmarshal/approvalId': approvalId },
  };
}

function publicRequest(r) {
  return {
    id: r.id, status: r.status, clientId: r.clientId, server: r.server, tool: r.tool, args: r.args, ruleId: r.ruleId, reason: r.reason,
    binding: r.binding, policyVersion: r.policyVersion, toolFingerprint: r.toolFingerprint, approvers: r.approvers, uses: r.uses,
    grantTtlSeconds: r.grantTtlSeconds, waiting: r.waiting, createdAt: new Date(r.createdAt).toISOString(), expiresAt: new Date(r.expiresAt).toISOString(),
    decidedBy: r.decidedBy || null, decidedAt: r.decidedAt ? new Date(r.decidedAt).toISOString() : null, note: r.note || null,
  };
}

function short(v) { return v ? String(v).replace('sha256:', '').slice(0, 12) : 'none'; }
