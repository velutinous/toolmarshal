// One connection from ToolMarshal to an upstream MCP server (per credential profile).
//
// Lifecycle: connecting -> ready -> (down -> connecting ...) -> closed.
// - connect and every call have timeouts (config: timeouts.connectMs / callMs)
// - a dropped connection is retried with capped exponential backoff
// - notifications/tools/list_changed triggers a re-list, so definition changes are seen
//   as soon as the server announces them; a periodic refresh catches servers that don't
// - cancellation: the downstream AbortSignal is passed to the SDK, which sends
//   notifications/cancelled upstream
import { EventEmitter } from 'node:events';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { ToolListChangedNotificationSchema, CallToolResultSchema } from '@modelcontextprotocol/sdk/types.js';
import { VERSION } from './version.js';

export class UpstreamUnavailable extends Error {
  constructor(message) { super(message); this.code = 'upstream_unavailable'; }
}

export class Upstream extends EventEmitter {
  /**
   * @param {object} server   parsed server config
   * @param {string} profile  credential profile name
   */
  constructor(server, profile, { log = () => {}, refreshMs = 60_000 } = {}) {
    super();
    this.server = server;
    this.profile = profile;
    this.key = `${server.id}#${profile}`;
    this.log = log;
    this.refreshMs = refreshMs;
    this.status = 'idle';
    this.lastError = null;
    this.tools = [];
    this.serverInfo = null;
    this.protocolVersion = null;
    this.connectedAt = null;
    this.attempt = 0;
    this.closed = false;
    this.client = null;
    this.stderrTail = [];
  }

  async start() {
    this.closed = false;
    await this.#connect();
  }

  async #connect() {
    if (this.closed) return;
    this.#setStatus('connecting');
    const client = new Client({ name: 'toolmarshal', version: VERSION }, { capabilities: {} });
    let transport;
    if (this.server.transport === 'stdio') {
      transport = new StdioClientTransport({
        command: this.server.command, args: this.server.args, cwd: this.server.cwd, env: this.server.env, stderr: 'pipe',
      });
      transport.stderr?.on('data', (chunk) => {
        const lines = String(chunk).split('\n').filter(Boolean);
        this.stderrTail.push(...lines);
        if (this.stderrTail.length > 20) this.stderrTail.splice(0, this.stderrTail.length - 20);
      });
    } else {
      const headers = this.server.credentialProfiles[this.profile]?.headers || {};
      transport = new StreamableHTTPClientTransport(new URL(this.server.url), { requestInit: { headers } });
    }
    const origSet = transport.setProtocolVersion?.bind(transport);
    transport.setProtocolVersion = (v) => { this.protocolVersion = v; origSet?.(v); };
    let timer;
    try {
      await Promise.race([
        client.connect(transport),
        new Promise((_, rej) => { timer = setTimeout(() => rej(new Error(`connect timed out after ${this.server.timeouts.connectMs}ms`)), this.server.timeouts.connectMs); }),
      ]);
      clearTimeout(timer);
      if (this.closed) { await client.close().catch(() => {}); return; }
      this.client = client;
      this.serverInfo = client.getServerVersion() || null;
      client.onclose = () => this.#onClose(client);
      client.onerror = (err) => { this.lastError = describe(err); };
      client.setNotificationHandler(ToolListChangedNotificationSchema, () => {
        this.refreshTools('list_changed notification').catch(() => {});
      });
      await this.refreshTools('connected');
      this.attempt = 0;
      this.connectedAt = new Date().toISOString();
      this.lastError = null;
      this.#setStatus('ready');
      clearInterval(this.refreshTimer);
      this.refreshTimer = setInterval(() => this.refreshTools('periodic refresh').catch(() => {}), this.refreshMs);
      this.refreshTimer.unref?.();
    } catch (err) {
      clearTimeout(timer);
      this.lastError = describe(err) + (this.stderrTail.length ? ` | stderr: ${this.stderrTail.slice(-3).join(' / ')}` : '');
      await client.close().catch(() => {});
      this.#scheduleReconnect();
    }
  }

  #onClose(client) {
    if (this.client !== client) return;
    this.client = null;
    clearInterval(this.refreshTimer);
    if (this.closed) return;
    this.lastError = this.lastError || 'connection closed by upstream';
    this.#scheduleReconnect();
  }

  #scheduleReconnect() {
    if (this.closed) return;
    this.#setStatus('down');
    const delay = Math.min(30_000, 250 * 2 ** Math.min(this.attempt, 7));
    this.attempt += 1;
    this.nextRetryAt = new Date(Date.now() + delay).toISOString();
    clearTimeout(this.retryTimer);
    this.retryTimer = setTimeout(() => this.#connect(), delay);
    this.retryTimer.unref?.();
  }

  /** Reconnect now (dashboard "retry" button). */
  retryNow() {
    if (this.status === 'ready' || this.status === 'connecting' || this.closed) return;
    clearTimeout(this.retryTimer);
    this.#connect();
  }

  #setStatus(s) {
    if (this.status === s) return;
    this.status = s;
    this.emit('status', s);
  }

  async refreshTools(reason) {
    const client = this.client;
    if (!client) return;
    const tools = [];
    let cursor;
    let pages = 0;
    do {
      const res = await client.listTools(cursor ? { cursor } : {}, { timeout: this.server.timeouts.callMs });
      tools.push(...res.tools);
      cursor = res.nextCursor;
      pages++;
    } while (cursor && pages < 50);
    this.tools = tools;
    this.toolsAt = new Date().toISOString();
    this.emit('tools', { tools, reason });
  }

  async callTool(name, args, { signal, timeoutMs } = {}) {
    const client = this.client;
    if (!client || this.status !== 'ready') {
      throw new UpstreamUnavailable(`upstream "${this.server.id}" is ${this.status}${this.lastError ? ` (${this.lastError})` : ''}`);
    }
    return client.callTool({ name, arguments: args }, CallToolResultSchema, {
      signal, timeout: timeoutMs ?? this.server.timeouts.callMs,
    });
  }

  info() {
    return {
      key: this.key, server: this.server.id, profile: this.profile, transport: this.server.transport,
      status: this.status, lastError: this.lastError, serverInfo: this.serverInfo, protocolVersion: this.protocolVersion,
      connectedAt: this.connectedAt, nextRetryAt: this.status === 'down' ? this.nextRetryAt : null, toolCount: this.tools.length,
      toolsAt: this.toolsAt || null,
    };
  }

  async close() {
    this.closed = true;
    clearTimeout(this.retryTimer);
    clearInterval(this.refreshTimer);
    const c = this.client;
    this.client = null;
    this.#setStatus('closed');
    if (c) await c.close().catch(() => {});
  }
}

function describe(err) {
  if (!err) return 'unknown error';
  return String(err.message || err).slice(0, 300);
}
