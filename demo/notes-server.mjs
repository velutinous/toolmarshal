#!/usr/bin/env node
// Demo upstream MCP server (Streamable HTTP) that requires its own bearer tokens and
// supports two scopes, to demonstrate scoped upstream credentials:
//   NOTES_RW_TOKEN  may read and add notes
//   NOTES_RO_TOKEN  may only read
// ToolMarshal holds these tokens; agents never see them, and the agent's own ToolMarshal
// token is never forwarded here (no token passthrough).
//
// Usage: NOTES_RW_TOKEN=... NOTES_RO_TOKEN=... node demo/notes-server.mjs [port]
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { ListToolsRequestSchema, CallToolRequestSchema, McpError, ErrorCode } from '@modelcontextprotocol/sdk/types.js';

const RW = process.env.NOTES_RW_TOKEN;
const RO = process.env.NOTES_RO_TOKEN;
if (!RW || !RO) { console.error('NOTES_RW_TOKEN and NOTES_RO_TOKEN are required'); process.exit(2); }
const port = Number(process.argv[2] || process.env.PORT || 7420);
const notes = [];
const seenAuth = []; // sha256 prefixes of Authorization headers received (for tests)

function scopeOf(req) {
  const h = req.headers.authorization || '';
  seenAuth.push(createHash('sha256').update(h).digest('hex').slice(0, 16));
  if (seenAuth.length > 100) seenAuth.shift();
  if (h === `Bearer ${RW}`) return 'notes:write';
  if (h === `Bearer ${RO}`) return 'notes:read';
  return null;
}

function mcpServer(scope) {
  const s = new Server({ name: 'toolmarshal-demo-notes', version: '1.0.0' }, { capabilities: { tools: {} } });
  s.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [
    { name: 'list_notes', description: 'List all notes.', annotations: { readOnlyHint: true }, inputSchema: { type: 'object', properties: {}, additionalProperties: false } },
    { name: 'add_note', description: 'Add a note (needs the notes:write scope).', inputSchema: { type: 'object', properties: { text: { type: 'string', minLength: 1, maxLength: 2000 } }, required: ['text'], additionalProperties: false } },
    { name: 'whoami', description: 'Show which scope the caller\'s credential has.', annotations: { readOnlyHint: true }, inputSchema: { type: 'object', properties: {}, additionalProperties: false } },
  ] }));
  s.setRequestHandler(CallToolRequestSchema, async (req) => {
    const t = (text, isError = false) => ({ content: [{ type: 'text', text }], isError });
    switch (req.params.name) {
      case 'list_notes': return t(notes.length ? notes.map((n, i) => `${i + 1}. ${n}`).join('\n') : '(no notes)');
      case 'add_note':
        if (scope !== 'notes:write') return t('forbidden: this credential only has notes:read', true);
        notes.push(String(req.params.arguments?.text));
        return t(`added note ${notes.length}`);
      case 'whoami': return t(`scope=${scope}`);
      default: throw new McpError(ErrorCode.InvalidParams, `unknown tool ${req.params.name}`);
    }
  });
  return s;
}

const http = createServer(async (req, res) => {
  if (req.url === '/debug/seen-auth') { res.writeHead(200, { 'content-type': 'application/json' }); return res.end(JSON.stringify(seenAuth)); }
  if (!req.url.startsWith('/mcp')) { res.writeHead(404); return res.end(); }
  const scope = scopeOf(req);
  if (!scope) { res.writeHead(401, { 'content-type': 'application/json' }); return res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32001, message: 'unauthorized' } })); }
  // stateless: a fresh server + transport per request
  const server = mcpServer(scope);
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  res.on('close', () => { transport.close(); server.close(); });
  await server.connect(transport);
  let body = '';
  for await (const c of req) body += c;
  let parsed;
  try { parsed = body ? JSON.parse(body) : undefined; } catch { res.writeHead(400); return res.end('bad json'); }
  await transport.handleRequest(req, res, parsed);
});
http.listen(port, '127.0.0.1', () => console.error(`demo notes server on http://127.0.0.1:${http.address().port}/mcp`));
