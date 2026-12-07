// Persistent state in SQLite (node:sqlite, built into Node 22.13+).
//
//  audit        append-only decision/outcome/event log with a hash chain
//  tool_defs    every distinct tool definition seen, by fingerprint
//  tool_state   the current and the trusted fingerprint of each tool
//  tool_changes detected additions, changes and removals with a structural diff
//  policy_versions every policy version that was loaded
//
// Tamper evidence: each audit row stores hash = H(prev_hash || canonical(row)). With
// TOOLMARSHAL_AUDIT_KEY set, H is HMAC-SHA256 keyed with it, so someone without the key
// cannot rebuild a consistent chain after editing rows. Anyone with write access to the
// database AND the key (e.g. the administrator) can rewrite history undetectably, so the
// log is tamper-evident, not tamper-proof. Export the chain head elsewhere to anchor it.
import { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { canonicalize, sha256, hmac } from './canonical.js';

const GENESIS = '0'.repeat(64);
const AUDIT_COLUMNS = ['ts', 'kind', 'call_id', 'client_id', 'claimed_client', 'server', 'tool', 'decision', 'rule_id', 'reason', 'policy_version', 'tool_fingerprint', 'args', 'outcome', 'duration_ms', 'detail'];

export class Store {
  constructor(path, { auditKey } = {}) {
    if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
    this.db = new DatabaseSync(path);
    this.auditKey = auditKey || null;
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA busy_timeout = 5000;
      CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS audit (
        seq INTEGER PRIMARY KEY, ts TEXT NOT NULL, kind TEXT NOT NULL, call_id TEXT,
        client_id TEXT, claimed_client TEXT, server TEXT, tool TEXT, decision TEXT, rule_id TEXT,
        reason TEXT, policy_version TEXT, tool_fingerprint TEXT, args TEXT, outcome TEXT,
        duration_ms INTEGER, detail TEXT, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS audit_call ON audit(call_id);
      CREATE INDEX IF NOT EXISTS audit_client ON audit(client_id, seq);
      CREATE INDEX IF NOT EXISTS audit_tool ON audit(server, tool, seq);
      CREATE TABLE IF NOT EXISTS tool_defs (fingerprint TEXT PRIMARY KEY, server TEXT NOT NULL, tool TEXT NOT NULL, definition TEXT NOT NULL, first_seen TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS tool_state (server TEXT NOT NULL, tool TEXT NOT NULL, current_fp TEXT, trusted_fp TEXT,
        trusted_by TEXT, trusted_at TEXT, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, removed INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (server, tool));
      CREATE TABLE IF NOT EXISTS tool_changes (id INTEGER PRIMARY KEY, ts TEXT NOT NULL, server TEXT NOT NULL, tool TEXT NOT NULL,
        change TEXT NOT NULL, before_fp TEXT, after_fp TEXT, diff TEXT NOT NULL, summary TEXT NOT NULL, status TEXT NOT NULL,
        reviewed_by TEXT, reviewed_at TEXT);
      CREATE TABLE IF NOT EXISTS policy_versions (version TEXT PRIMARY KEY, name TEXT NOT NULL, document TEXT NOT NULL,
        loaded_at TEXT NOT NULL, source TEXT NOT NULL);
    `);
    const keyCheck = this.auditKey ? sha256('toolmarshal-key-check:' + this.auditKey) : 'none';
    const stored = this.db.prepare('SELECT value FROM meta WHERE key = ?').get('audit_key_check');
    const count = this.db.prepare('SELECT COUNT(*) AS n FROM audit').get().n;
    if (!stored) this.db.prepare('INSERT INTO meta (key, value) VALUES (?, ?)').run('audit_key_check', keyCheck);
    else if (stored.value !== keyCheck && count > 0) {
      throw new Error('TOOLMARSHAL_AUDIT_KEY does not match the key this audit database was created with (or was added/removed). Use the original key or a new data directory.');
    }
    this.insertAudit = this.db.prepare(`INSERT INTO audit (${AUDIT_COLUMNS.join(', ')}, prev_hash, hash) VALUES (${AUDIT_COLUMNS.map(() => '?').join(', ')}, ?, ?)`);
    this.lastHash = this.db.prepare('SELECT hash FROM audit ORDER BY seq DESC LIMIT 1').get()?.hash || GENESIS;
  }

  chainHash(prev, row) {
    const body = prev + canonicalize(row);
    return this.auditKey ? hmac(this.auditKey, body) : sha256(body);
  }

  /** Append an audit record. `rec` values must already be redacted. Returns the stored row. */
  audit(rec) {
    const row = {};
    for (const c of AUDIT_COLUMNS) row[c] = null;
    row.ts = new Date().toISOString();
    Object.assign(row, {
      kind: rec.kind, call_id: rec.callId ?? null, client_id: rec.clientId ?? null, claimed_client: rec.claimedClient ?? null,
      server: rec.server ?? null, tool: rec.tool ?? null, decision: rec.decision ?? null, rule_id: rec.ruleId ?? null,
      reason: rec.reason ?? null, policy_version: rec.policyVersion ?? null, tool_fingerprint: rec.toolFingerprint ?? null,
      args: rec.args === undefined ? null : JSON.stringify(rec.args), outcome: rec.outcome ?? null,
      duration_ms: rec.durationMs ?? null, detail: rec.detail === undefined ? null : JSON.stringify(rec.detail),
    });
    const hash = this.chainHash(this.lastHash, row);
    const info = this.insertAudit.run(...AUDIT_COLUMNS.map((c) => row[c]), this.lastHash, hash);
    const stored = { seq: Number(info.lastInsertRowid), ...row, prev_hash: this.lastHash, hash };
    this.lastHash = hash;
    return stored;
  }

  /** Recompute the chain. Returns {ok, count, head, firstBadSeq?, problem?}. */
  verifyAudit() {
    let prev = GENESIS;
    let count = 0;
    for (const r of this.db.prepare('SELECT * FROM audit ORDER BY seq').iterate()) {
      if (r.prev_hash !== prev) return { ok: false, count, firstBadSeq: r.seq, problem: 'prev_hash does not link to the previous record (row deleted or reordered)' };
      const row = {};
      for (const c of AUDIT_COLUMNS) row[c] = r[c];
      if (this.chainHash(prev, row) !== r.hash) return { ok: false, count, firstBadSeq: r.seq, problem: 'record contents do not match its hash (row edited)' };
      prev = r.hash;
      count++;
    }
    return { ok: true, count, head: prev, keyed: !!this.auditKey };
  }

  searchAudit({ q, client, server, tool, decision, kind, outcome, since, until, callId, limit = 200, beforeSeq } = {}) {
    const where = [];
    const params = [];
    const eq = (col, v) => { if (v) { where.push(`${col} = ?`); params.push(v); } };
    eq('client_id', client); eq('server', server); eq('tool', tool); eq('decision', decision); eq('kind', kind); eq('outcome', outcome); eq('call_id', callId);
    if (since) { where.push('ts >= ?'); params.push(since); }
    if (until) { where.push('ts <= ?'); params.push(until); }
    if (beforeSeq) { where.push('seq < ?'); params.push(Number(beforeSeq)); }
    if (q) {
      where.push("(reason LIKE ? ESCAPE '\\' OR args LIKE ? ESCAPE '\\' OR detail LIKE ? ESCAPE '\\' OR tool LIKE ? ESCAPE '\\' OR rule_id LIKE ? ESCAPE '\\')");
      const like = '%' + String(q).replace(/[\\%_]/g, (m) => '\\' + m) + '%';
      params.push(like, like, like, like, like);
    }
    const sql = `SELECT * FROM audit ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY seq DESC LIMIT ?`;
    params.push(Math.min(Math.max(1, Number(limit) || 200), 5000));
    return this.db.prepare(sql).all(...params).map(decodeAudit);
  }

  auditStats(sinceIso) {
    return this.db.prepare(`SELECT decision, COUNT(*) AS n FROM audit WHERE kind = 'decision' AND ts >= ? GROUP BY decision`).all(sinceIso);
  }

  // ------------------------------------------------------------ tool definitions

  getToolState(server, tool) {
    return this.db.prepare('SELECT * FROM tool_state WHERE server = ? AND tool = ?').get(server, tool);
  }

  listToolStates(server) {
    return server
      ? this.db.prepare('SELECT * FROM tool_state WHERE server = ? ORDER BY tool').all(server)
      : this.db.prepare('SELECT * FROM tool_state ORDER BY server, tool').all();
  }

  getDefinition(fp) {
    const r = this.db.prepare('SELECT definition FROM tool_defs WHERE fingerprint = ?').get(fp);
    return r ? JSON.parse(r.definition) : null;
  }

  saveDefinition(server, tool, fp, def) {
    this.db.prepare('INSERT OR IGNORE INTO tool_defs (fingerprint, server, tool, definition, first_seen) VALUES (?, ?, ?, ?, ?)')
      .run(fp, server, tool, JSON.stringify(def), new Date().toISOString());
  }

  upsertToolState(server, tool, fields) {
    const now = new Date().toISOString();
    const cur = this.getToolState(server, tool);
    if (!cur) {
      this.db.prepare('INSERT INTO tool_state (server, tool, current_fp, trusted_fp, trusted_by, trusted_at, first_seen, last_seen, removed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
        .run(server, tool, fields.current_fp ?? null, fields.trusted_fp ?? null, fields.trusted_by ?? null, fields.trusted_at ?? null, now, now, fields.removed ?? 0);
      return;
    }
    const next = { ...cur, ...fields, last_seen: now };
    this.db.prepare('UPDATE tool_state SET current_fp = ?, trusted_fp = ?, trusted_by = ?, trusted_at = ?, last_seen = ?, removed = ? WHERE server = ? AND tool = ?')
      .run(next.current_fp, next.trusted_fp, next.trusted_by, next.trusted_at, next.last_seen, next.removed, server, tool);
  }

  addToolChange(c) {
    const info = this.db.prepare('INSERT INTO tool_changes (ts, server, tool, change, before_fp, after_fp, diff, summary, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .run(new Date().toISOString(), c.server, c.tool, c.change, c.beforeFp ?? null, c.afterFp ?? null, JSON.stringify(c.diff ?? []), c.summary, c.status);
    return Number(info.lastInsertRowid);
  }

  listToolChanges({ server, tool, limit = 200 } = {}) {
    const where = [];
    const params = [];
    if (server) { where.push('server = ?'); params.push(server); }
    if (tool) { where.push('tool = ?'); params.push(tool); }
    params.push(limit);
    return this.db.prepare(`SELECT * FROM tool_changes ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY id DESC LIMIT ?`).all(...params)
      .map((r) => ({ ...r, diff: JSON.parse(r.diff) }));
  }

  markChangesReviewed(server, tool, afterFp, by) {
    this.db.prepare("UPDATE tool_changes SET status = 'reviewed', reviewed_by = ?, reviewed_at = ? WHERE server = ? AND tool = ? AND status = 'needs-review' AND after_fp = ?")
      .run(by, new Date().toISOString(), server, tool, afterFp);
    this.db.prepare("UPDATE tool_changes SET status = 'superseded' WHERE server = ? AND tool = ? AND status = 'needs-review'")
      .run(server, tool);
  }

  // ------------------------------------------------------------ policy versions

  recordPolicyVersion(policy, source) {
    this.db.prepare('INSERT OR IGNORE INTO policy_versions (version, name, document, loaded_at, source) VALUES (?, ?, ?, ?, ?)')
      .run(policy.version, policy.name, JSON.stringify(policy.doc), new Date().toISOString(), source);
  }

  listPolicyVersions(limit = 50) {
    return this.db.prepare('SELECT version, name, loaded_at, source FROM policy_versions ORDER BY loaded_at DESC LIMIT ?').all(limit);
  }

  getPolicyVersion(version) {
    const r = this.db.prepare('SELECT * FROM policy_versions WHERE version = ?').get(version);
    return r ? { ...r, document: JSON.parse(r.document) } : null;
  }

  close() { this.db.close(); }
}

function decodeAudit(r) {
  return { ...r, args: r.args ? JSON.parse(r.args) : null, detail: r.detail ? JSON.parse(r.detail) : null };
}
