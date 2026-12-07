// Exportable audit report. Records are already redacted when written; the report runs
// the redactor again (patterns may have improved since) and drops session ids.
import { VERSION } from './version.js';

export function buildReport(gateway, filters = {}) {
  const { format, ...rest } = filters;
  const records = gateway.store.searchAudit({ ...rest, limit: Math.min(Number(rest.limit) || 5000, 5000) })
    .map((r) => {
      const detail = r.detail ? gateway.redactor.scrubValue(r.detail) : null;
      if (detail) delete detail.sessionId;
      return { ...r, args: r.args ? gateway.redactor.scrubValue(r.args) : null, reason: r.reason ? gateway.redactor.scrubText(r.reason) : null, detail };
    });
  const verify = gateway.store.verifyAudit();
  const count = (key, filter = () => true) => records.filter(filter).reduce((m, r) => { const k = r[key] ?? '(none)'; m[k] = (m[k] || 0) + 1; return m; }, {});
  const summary = {
    records: records.length,
    decisions: count('decision', (r) => r.kind === 'decision'),
    outcomes: count('outcome', (r) => r.kind === 'outcome'),
    byClient: count('client_id', (r) => r.kind === 'decision'),
    byTool: count('tool', (r) => r.kind === 'decision'),
    toolChanges: records.filter((r) => r.kind === 'tool_change').length,
  };
  const meta = {
    generatedAt: new Date().toISOString(), toolmarshalVersion: VERSION, filters: rest,
    policy: { name: gateway.policy?.name || null, version: gateway.policy?.version || null },
    chain: verify,
    note: 'Arguments and messages are redacted. The hash chain makes edits to the stored log detectable by anyone who re-verifies it; it is not tamper-proof against an administrator with database access' + (verify.keyed ? ' and the audit key.' : '.'),
  };
  const json = { meta, summary, records };
  const cols = ['seq', 'ts', 'kind', 'call_id', 'client_id', 'server', 'tool', 'decision', 'rule_id', 'outcome', 'duration_ms', 'reason', 'args', 'hash'];
  const csvCell = (v) => {
    let s = v == null ? '' : typeof v === 'object' ? JSON.stringify(v) : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; // spreadsheet formula injection
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const csv = [cols.join(','), ...records.map((r) => cols.map((c) => csvCell(r[c])).join(','))].join('\n') + '\n';
  const md = [
    `# ToolMarshal audit report`, '',
    `Generated ${meta.generatedAt} by ToolMarshal ${VERSION}.`, '',
    `Policy: **${meta.policy.name}** \`${meta.policy.version}\``, '',
    `Audit chain: ${verify.ok ? `verified, ${verify.count} records, head \`${verify.head}\`${verify.keyed ? ' (HMAC-keyed)' : ''}` : `**FAILED** at record ${verify.firstBadSeq}: ${verify.problem}`}`, '',
    `> ${meta.note}`, '',
    '## Summary', '',
    '| Decision | Count |', '|---|---|', ...Object.entries(summary.decisions).map(([k, v]) => `| ${k} | ${v} |`), '',
    '| Outcome | Count |', '|---|---|', ...Object.entries(summary.outcomes).map(([k, v]) => `| ${k} | ${v} |`), '',
    '## Records', '',
    '| # | Time (UTC) | Kind | Client | Tool | Decision / outcome | Rule | Reason |', '|---|---|---|---|---|---|---|---|',
    ...records.slice(0, 1000).map((r) => `| ${r.seq} | ${r.ts} | ${r.kind} | ${r.client_id || ''} | ${r.server ? `${r.server}/${r.tool || ''}` : ''} | ${r.decision || r.outcome || ''} | ${r.rule_id || ''} | ${(r.reason || '').replace(/\|/g, '\\|').replace(/\n/g, ' ').slice(0, 160)} |`),
    records.length > 1000 ? `\n_${records.length - 1000} more records in the JSON/CSV export._` : '',
  ].join('\n') + '\n';
  return { json, csv, markdown: md };
}
