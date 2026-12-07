# Integration guide

## What has been tested

These combinations were run on 2026-12-07 with Node 22.23 by `test/interop/run.mjs`. The results are in [interop-results.json](interop-results.json).

| Client | Through | Upstream | What was checked | Result |
|---|---|---|---|---|
| MCP Inspector CLI 2.18.0 (`@modelcontextprotocol/inspector`) | Streamable HTTP | `@modelcontextprotocol/server-filesystem` 2.4.2 (stdio) | tools/list filtered by policy; allowed read; read of `secret.txt` denied by an argument rule; write held for approval, then succeeds on retry after approval | pass |
| Claude Code 2.1.337 | Streamable HTTP (`claude mcp add --transport http`) | same | `claude mcp list` health check reports Connected | pass (connection only, see below) |
| ToolMarshal stdio bridge, driven by the SDK client | stdio to Streamable HTTP | same | list, allowed read, denied move | pass |
| MCP TypeScript SDK client 1.32.2 | Streamable HTTP | demo stdio server and demo HTTP server | everything in the end-to-end suite (45 tests) and the demo | pass |

**Claude Code limitation:** only the connection health check was run. No model-driven session was started, because the interop run uses no model credentials, so a tool call made by Claude Code itself through ToolMarshal has not been tested. The same MCP requests are covered by the Inspector and SDK tests.

Not tested: Claude Desktop, Cursor, VS Code, Windsurf, Codex, Goose, Python SDK clients, and any upstream other than the ones listed. They should work if they speak Streamable HTTP, or stdio through the bridge, but that is an expectation, not a test result. Reports are welcome.

To repeat the interop run (it downloads the pinned packages with `npx` and skips Claude Code if `claude` is not installed):

```sh
node test/interop/run.mjs > interop.json
```

## Connecting a client

Every client needs its own token. Create one with `toolmarshal token <client-id>` and put the printed hash under `clients` in the config.

### Clients with Streamable HTTP support

Point the client at `http://127.0.0.1:7410/mcp` and send the header `Authorization: Bearer <client token>`.

**Claude Code:**

```sh
claude mcp add --transport http toolmarshal http://127.0.0.1:7410/mcp \
  --header "Authorization: Bearer $TOOLMARSHAL_TOKEN"
```

**MCP Inspector CLI:**

```sh
npx @modelcontextprotocol/inspector@2.18.0 --cli http://127.0.0.1:7410/mcp --transport http \
  --header "Authorization: Bearer $TOOLMARSHAL_TOKEN" --method tools/list
```

**A JSON config file** for clients that accept a URL and headers (the exact key names differ between clients; check yours):

```json
{
  "mcpServers": {
    "toolmarshal": {
      "type": "http",
      "url": "http://127.0.0.1:7410/mcp",
      "headers": { "Authorization": "Bearer tm_..." }
    }
  }
}
```

### Clients that only launch stdio servers

Use the bridge. The client launches it like any stdio server; the token is read from the environment so it does not show up in process listings.

```json
{
  "mcpServers": {
    "toolmarshal": {
      "command": "toolmarshal",
      "args": ["bridge", "--url", "http://127.0.0.1:7410/mcp"],
      "env": { "TOOLMARSHAL_TOKEN": "tm_..." }
    }
  }
}
```

This assumes `toolmarshal` is installed globally from the release package. From a source checkout, use `"command": "node"` with `"args": ["/path/to/toolmarshal/src/cli.js", "bridge", "--url", "..."]`.

## Adding upstream servers

```json
"servers": {
  "files": {
    "transport": "stdio",
    "command": "npx",
    "args": ["-y", "@modelcontextprotocol/server-filesystem@2.4.2", "/srv/workspace"],
    "env": { "SOME_KEY": "${env:SOME_KEY}" },
    "timeouts": { "connectMs": 60000, "callMs": 30000 }
  },
  "tickets": {
    "transport": "http",
    "url": "https://mcp.internal.example/mcp",
    "headers": { "Authorization": "Bearer ${env:TICKETS_RW_TOKEN}" },
    "clientCredentials": {
      "ci-bot": { "headers": { "Authorization": "Bearer ${env:TICKETS_RO_TOKEN}" } }
    }
  }
}
```

- Pin package versions. Unpinned `npx -y` runs whatever was published last.
- Stdio servers get a minimal environment (the MCP SDK default: `HOME`, `LOGNAME`, `PATH`, `SHELL`, `TERM`, `USER`, or the Windows equivalents) plus the `env` you configure. Your shell's other variables are not passed on.
- `${env:NAME}` values are read when the gateway starts. A missing variable stops the gateway from starting. Every value read this way is also registered as a secret and scrubbed from results and logs.
- `clientCredentials` lets a client use a narrower upstream credential. Clients without an entry use the server's default `headers`.

## Running in a container

See the [README](../README.md#run-in-a-container). The image runs the gateway as a non-root user with the config, policy and data mounted from the host. Stdio upstreams run inside the same container, so the image needs whatever runtime they use. The Dockerfile is based on the official Node image, so `npx` servers work.
