// stdio <-> Streamable HTTP bridge, for MCP clients that can only launch stdio servers.
// The client launches `toolmarshal bridge --url http://127.0.0.1:7410/mcp`, and the
// bridge forwards tools/list and tools/call to the gateway with the client's token
// (read from the TOOLMARSHAL_TOKEN environment variable, never from the command line,
// so it does not show up in process listings).
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { ListToolsRequestSchema, CallToolRequestSchema, ToolListChangedNotificationSchema, CallToolResultSchema } from '@modelcontextprotocol/sdk/types.js';
import { VERSION } from './version.js';

export async function runBridge({ url, token, callTimeoutMs = 15 * 60_000 }) {
  if (!token) throw new Error('set TOOLMARSHAL_TOKEN to this client\'s ToolMarshal token');
  const upstream = new Client({ name: 'toolmarshal-bridge', version: VERSION }, { capabilities: {} });
  await upstream.connect(new StreamableHTTPClientTransport(new URL(url), { requestInit: { headers: { Authorization: `Bearer ${token}` } } }));
  const server = new Server({ name: 'toolmarshal', version: VERSION }, { capabilities: { tools: { listChanged: true } } });
  server.setRequestHandler(ListToolsRequestSchema, async (req) => upstream.listTools(req.params));
  // Long timeout: a call may wait for a human approval at the gateway.
  server.setRequestHandler(CallToolRequestSchema, async (req, extra) => upstream.callTool(req.params, CallToolResultSchema, { signal: extra.signal, timeout: callTimeoutMs }));
  upstream.setNotificationHandler(ToolListChangedNotificationSchema, () => server.sendToolListChanged().catch(() => {}));
  upstream.onclose = () => { process.stderr.write('toolmarshal bridge: gateway connection closed\n'); process.exit(1); };
  await server.connect(new StdioServerTransport());
}
