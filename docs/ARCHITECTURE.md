# Architecture

ToolMarshal is one Node.js process with no external services. It sits between MCP clients and MCP servers.

```
                 client token                           upstream credentials
 MCP client  ──────────────────▶ ┌─────────────────────────────┐ ──────────────────▶  MCP server (stdio,
 (HTTP, or stdio via bridge)     │          ToolMarshal         │                      spawned from config)
                                 │                              │ ──────────────────▶  MCP server (Streamable HTTP)
                                 │  /mcp   MCP endpoint          │
 Admin  ───────────────────────▶ │  /api   admin API + SSE       │
 (dashboard or curl)  admin token│  /ui    dashboard (static)    │
                                 │                              │
                                 │  SQLite: audit chain, tool   │
                                 │  definitions, policy history │
                                 └─────────────────────────────┘
```

## Modules

| File | Responsibility |
|---|---|
| `src/cli.js` | Commands: `init`, `serve`, `validate`, `simulate`, `token`, `audit verify/export`, `bridge` |
| `src/config.js` | Load and validate the gateway config; `${env:...}` interpolation; collect secret values for scrubbing |
| `src/server.js` | HTTP server: authentication, host/origin checks, MCP sessions (SDK Streamable HTTP transport), admin API, SSE, static dashboard |
| `src/gateway.js` | The decision pipeline, tool catalogue, policy loading and reloading, approvals, audit records |
| `src/policy.js` | Policy validation, compilation and evaluation (pure functions) |
| `src/approvals.js` | Approval requests and grants, binding digests, waiting with cancellation |
| `src/limits.js` | Sliding-window rate limits and concurrency limits |
| `src/fingerprint.js` | Tool definition fingerprints and structural diffs |
| `src/upstream.js` | One SDK client per upstream and credential profile; connect, reconnect with backoff, list_changed, timeouts |
| `src/store.js` | SQLite (`node:sqlite`): audit hash chain, tool definitions and change history, policy versions |
| `src/redact.js` | Known-secret scrubbing for model-visible data; pattern-based redaction for logs |
| `src/report.js` | Audit reports in JSON, CSV and Markdown |
| `src/bridge.js` | stdio to Streamable HTTP bridge for stdio-only clients |
| `ui/` | Dashboard: plain HTML, CSS and JavaScript, no build step, no third-party code |

Runtime dependencies: `@modelcontextprotocol/sdk`, `ajv`, `ajv-formats`, `zod` (required by the SDK).

## A tool call, step by step

1. **Authenticate.** The bearer token is hashed with SHA-256 and compared, in constant time, against the hashes in the config. The result is a client id. Nothing the client says about itself (`clientInfo`, other headers) is used. A session id belongs to the client that created it.
2. **Policy loaded?** If no valid policy is loaded, deny.
3. **Tool exists?** `files__write_file` is split into server `files` and tool `write_file`. Unknown server or tool: deny. If the upstream is down, the last known definition is used for the decision and the call then fails as `upstream_unavailable`.
4. **Definition reviewed?** The tool's current fingerprint must equal its trusted fingerprint. Otherwise it is quarantined: deny.
5. **Arguments valid?** The arguments are validated against the tool's `inputSchema` with Ajv (draft 2020-12 or draft-07). A schema that cannot be compiled fails closed.
6. **Policy rules.** Every rule is evaluated and traced; precedence deny > approve > allow > default decides.
7. **Limits.** Every applicable rate and concurrency limit must have room.
8. **Approval** (only for `approve`). An active grant whose binding matches is consumed. Otherwise a request is created or joined, and the call waits up to `holdSeconds`. If still undecided, the client gets a pending result with the request id.
9. **Forward** to the upstream with the client's credential profile, a timeout and an abort signal tied to the client's request.
10. **Scrub** known secret values from the result.
11. **Audit** the decision and the outcome (`ok`, `tool_error`, `upstream_error`, `upstream_unavailable`, `timeout`, `cancelled`, ...).

Steps 1 to 8 are a pure function of the current state (`Gateway.decide`). The simulator calls the same function without consuming limits or approvals, so what the dashboard shows is what enforcement does.

## State

| State | Where | Survives restart |
|---|---|---|
| Config, policy | Files | yes |
| Audit log | SQLite, hash chain | yes |
| Tool definitions, trusted fingerprints, change history | SQLite | yes |
| Policy versions (every applied document) | SQLite | yes |
| Approval requests and grants | Memory | no (fail closed) |
| Rate and concurrency counters | Memory | no |
| MCP sessions | Memory | no (clients reconnect) |

## Audit chain

Each record stores `hash = H(prev_hash || canonical(record))`, where `H` is SHA-256, or HMAC-SHA-256 when `auditKeyEnv` names a key. A key-check value in the database stops the gateway from starting with a different key. `toolmarshal audit verify` recomputes the chain and reports the first record that does not match, catching edited, deleted and reordered rows. Arguments are stored redacted, or not at all with `storeArguments: "none"`.

## Policy reloads

The policy file is watched (`fs.watch` plus a 2-second content-hash poll, because editors replace files in ways `fs.watch` can miss). A changed file is validated; if valid, it replaces the active policy atomically, a new version is recorded, and every pending approval and grant is invalidated. Saving from the dashboard writes to a temporary file and renames it over the policy file.

## Why these choices

- **Fixed precedence rather than first-match.** Rule order is a common source of mistakes in firewall-style configs. With fixed precedence, adding an allow rule can never override an existing deny.
- **No allow-by-default.** A gateway that lets unknown calls through is not doing its job.
- **Approvals as tool results, not protocol errors.** A pending approval is returned as a normal `isError: true` result with an explanation, so the model can tell the user what is going on and retry. Protocol errors tend to be shown as failures and dropped.
- **Single process, SQLite.** Easy to run and inspect. The cost is no horizontal scaling (see the threat model).
- **The official SDK** for both sides, so protocol behaviour follows the reference implementation.
