# Research notes

This file records what was checked before and during the build of ToolMarshal 0.1.0-beta.1. It covers the protocol, the existing tools, the complaints that shaped the design, and the name. It was written on 2026-12-07. Everything here is as of that date, and anything described as another project's feature comes from that project's own README or docs, not from testing it.

## 1. The protocol

Sources read:

- MCP specification 2025-11-25, Tools and Security Best Practices pages (`modelcontextprotocol.io/specification/2025-11-25/...`).
- MCP specification 2026-07-28 changelog and Security Best Practices (`modelcontextprotocol.io/specification/2026-07-28/...`).
- TypeScript SDK source: `@modelcontextprotocol/sdk` 1.32.2 and the v2 packages `@modelcontextprotocol/server` / `@modelcontextprotocol/client` 2.4.0, read from the npm tarballs.

What mattered for the design:

| Fact | Consequence for ToolMarshal |
|---|---|
| The Tools page says there SHOULD be a human in the loop able to deny tool invocations, and that clients SHOULD show confirmation prompts for sensitive operations. | Approvals are a first-class policy effect, not a plugin. |
| Tool annotations (`readOnlyHint`, `destructiveHint`, ...) are hints, and clients must treat them as untrusted unless the server is trusted. | Policy rules never read annotations. Rules name tools explicitly. |
| Tool names SHOULD be 1-128 characters from `A-Z a-z 0-9 _ - .`, and aggregating proxies are told to avoid collisions. | Tools are exposed as `<server>__<tool>`; server ids may not contain `__`. |
| Security Best Practices warn that a local proxy which launches stdio servers can be made to run arbitrary commands. | Upstream commands come only from the config file. The admin API can edit the policy, never the config. |
| Security Best Practices forbid token passthrough: a proxy must not forward the client's token to the upstream. | Client tokens end at ToolMarshal. Upstream credentials are configured separately, per server and optionally per client. |
| Streamable HTTP servers should validate `Origin` and bind to localhost when run locally (DNS rebinding). | Host allowlist (loopback by default), Origin check, 421 on a foreign Host header. |
| Revision 2026-07-28 removes protocol sessions and `initialize`, adds `server/discover`, and changes result typing. | Not supported in this beta: the official SDKs (v1 1.32.2 and v2 2.4.0) still negotiate 2025-11-25 at most. See [PROTOCOL_SUPPORT.md](PROTOCOL_SUPPORT.md). |

## 2. Existing tools

Checked from each project's README on the default branch, 2026-12-07. "Not documented" means I could not find it in the README; it may exist elsewhere.

| Project | What it is | Tool-level policy | Argument-level rules | Human approval | Tool-definition change handling | Audit |
|---|---|---|---|---|---|---|
| [docker/mcp-gateway](https://github.com/docker/mcp-gateway) | Gateway for Docker's MCP catalog; runs servers in containers | Tool allowlists per profile | Not documented | Not documented | Not documented | Logging and call tracing |
| [agentgateway/agentgateway](https://github.com/agentgateway/agentgateway) | Rust data plane for MCP, A2A and LLM traffic | "Fine-grained RBAC with CEL policy engine" | Possible through CEL expressions (not verified here) | Not documented | Not documented | OpenTelemetry metrics, logs, traces |
| [IBM/mcp-context-forge](https://github.com/IBM/mcp-context-forge) | Registry and federating proxy for MCP, A2A, REST/gRPC | RBAC | Via plugins (40+) | Not documented | Not documented | Audit headers across gateways |
| [microsoft/mcp-gateway](https://github.com/microsoft/mcp-gateway) | Kubernetes reverse proxy and session router for MCP | RBAC at adapter (server) level | Not documented | Not documented | Not documented | Not documented |
| [lasso-security/mcp-gateway](https://github.com/lasso-security/mcp-gateway) | Proxy with guardrail plugins | Plugin-based | Guardrails inspect content (PII, secrets, injection) | Not documented | Not documented | Via plugins |
| [invariantlabs-ai/mcp-scan](https://github.com/invariantlabs-ai/mcp-scan) / [snyk/agent-scan](https://github.com/snyk/agent-scan) | Scanner for MCP configurations | n/a (scanner) | n/a | n/a | Scans tool descriptions for poisoning; CLI output marked experimental | n/a |

Two things stood out:

1. The maintained gateways put their effort into routing, authentication, multi-tenancy and observability. Policy is either per tool or delegated to a general expression language or plugins.
2. I found no gateway README that documents an approval bound to the exact arguments of a call, or that quarantines a tool when its definition changes.

## 3. Complaints and open questions

Issues read in full or in their summary on 2026-12-07:

- **Argument-level permissions are the most repeated request.**
  - anthropics/claude-code [#18016](https://github.com/anthropics/claude-code/issues/18016) (2026-01-13), "Support parameter-level filtering for MCP tool permissions", gives the example of allowing `mcp__slack__send_message` only to specific channels.
  - [#29454](https://github.com/anthropics/claude-code/issues/29454) (2026-02-27) asks for argument-level patterns in MCP permission rules, with parity with Bash rules.
  - [#48282](https://github.com/anthropics/claude-code/issues/48282) (2026-04-15) asks for MCP permission rules that match arguments.
- **Tool-level lists are too coarse.** [#30142](https://github.com/anthropics/claude-code/issues/30142) (2026-03-02) asks servers to declare read-only versus read-write tools and mentions needing more than 80 individual permission entries.
- **Automatic classification gets it wrong both ways.**
  - [#89951](https://github.com/anthropics/claude-code/issues/89951) (2026-08-26): an auto-mode classifier denied read-only MCP tools on a server named "production".
  - [#37971](https://github.com/anthropics/claude-code/issues/37971) (2026-03-23): read-only Chrome MCP tools ran without a prompt.
- **Allowlists that do not stick.** Cursor forum threads report MCP allowlist entries that keep re-prompting: [164296](https://forum.cursor.com/t/mcp-tools-in-permissions-allowlist-are-still-prompting-for-approval-every-time/164296) and [169566](https://forum.cursor.com/t/mcp-allowlist-entries-are-written-but-never-matched-every-mcp-call-re-prompts/169566). A further thread asks for [granular approval options](https://forum.cursor.com/t/granular-approval-options-for-terminal-commands-and-mcp-tool-calls/163631).
- **Definitions that change under you.** modelcontextprotocol [#3452](https://github.com/modelcontextprotocol/modelcontextprotocol/issues/3452) (2026-10-24) proposes a SEP for mandatory tool-definition integrity (description pinning). It shows the protocol does not yet give clients a way to know a definition is the one they reviewed.
- **Retries can repeat effects.** modelcontextprotocol [#3394](https://github.com/modelcontextprotocol/modelcontextprotocol/issues/3394) (2026-09-27): a lost response to a mutating `tools/call` can lead to the effect being executed twice. This is why ToolMarshal approvals are single-use by default.
- **Unpinned launchers.** modelcontextprotocol [#3431](https://github.com/modelcontextprotocol/modelcontextprotocol/issues/3431) (2026-10-13): quickstart configs use unpinned `npx -y`. The interop script pins the versions it tested.

## 4. The gap ToolMarshal aims at

A small, self-hosted gateway that a single developer or a small team can read end to end, combining:

1. **Allow, deny and approve rules that match on arguments.** Globs, patterns, ranges, enums and a path-containment check. Fixed precedence, so rule order cannot open a hole.
2. **Approvals bound to the exact call.** The binding covers the client, server, tool, canonical arguments, policy version and tool fingerprint. Approvals are single-use by default, and a modified or replayed call needs a new one.
3. **Quarantine on definition change.** Each tool definition is fingerprinted. A changed tool is hidden and blocked until an admin reviews the diff, and the change invalidates outstanding approvals.
4. **A tamper-evident audit log**, hash-chained and optionally HMAC-keyed, with a verifier and redacted exports.

It does not try to compete on routing, multi-tenant RBAC, OAuth brokering or Kubernetes deployment. The bigger gateways already do that, and ToolMarshal can sit behind or in front of them.

## 5. Name

The brief used the working name "ToolGate". Checked on 2026-12-07:

- npm `toolgate`: taken, by an MCP approval middleware.
- GitHub: several repositories named toolgate, at least one of them an MCP proxy.
- `toolmarshal`: free on npm, about one unrelated GitHub hit, no MCP project.

Decision: **ToolMarshal**. A marshal directs traffic and enforces rules, which is what the gateway does to tool calls.
