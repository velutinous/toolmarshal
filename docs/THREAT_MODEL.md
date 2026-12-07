# Threat model

ToolMarshal is a policy enforcement point for MCP tool calls. This document says what it defends against, what it assumes and what it does not do. Read it before relying on it.

## The enforcement boundary

**ToolMarshal only controls calls that pass through it.** It is a proxy, not a sandbox. If an agent can reach an MCP server, a shell, a browser or an API by any other route, ToolMarshal sees none of that traffic. For the policy to mean anything:

- The agent must be configured with ToolMarshal as its only route to the governed servers.
- The upstream servers should not be reachable by the agent directly. Stdio upstreams are spawned by ToolMarshal and are only reachable through it. HTTP upstreams should listen where the agent cannot reach them, or require credentials the agent does not have.
- The agent should not hold the upstream credentials. ToolMarshal keeps them in its own config and does not reveal them to clients.
- The agent should not be able to edit ToolMarshal's config, policy file, data directory or admin token.

## Assets

1. Whatever the upstream tools can change or read: files, tickets, messages, money.
2. Upstream credentials (API keys, tokens in headers or environment variables).
3. The integrity of the policy, the approvals and the audit log.

## Actors

| Actor | Trust |
|---|---|
| Operator who writes the config | Trusted. Config controls what processes are spawned. |
| Admin (dashboard / admin API token) | Trusted to edit the policy, approve calls and trust tool definitions. |
| MCP client / agent (client token) | Untrusted. Its intent may be steered by prompt injection from any content it reads. |
| Upstream MCP server | Partly trusted. Its tool definitions and results are treated as untrusted data. It may change its definitions at any time. |
| Network peers | Untrusted. |

## Threats and what ToolMarshal does

| Threat | Mitigation | Tested by |
|---|---|---|
| Agent calls a tool it should not | Default deny; explicit allow/deny/approve rules; fixed precedence (deny > approve > allow > default) | `test/policy.test.js`, `e2e: discovery`, demo step 2 |
| Agent passes a dangerous argument to an allowed tool | Argument constraints, `pathWithin`, schema validation of arguments before policy; type mismatches fail closed | `test/policy.test.js`, `e2e: discovery`, demo step 2 |
| Agent pretends to be another client | Identity comes from the bearer token only; `clientInfo.name` is recorded but never used for decisions; sessions are bound to the client that created them | `e2e: identity`, demo step 7 |
| Agent reuses an approval for a different call | Approval binding covers client, server, tool, canonical arguments, policy version and tool fingerprint | `e2e: approvals`, demo step 5 |
| Agent replays an approved call | Single-use grants by default; bounded `uses` and expiry | `e2e: approvals`, demo step 4 |
| Admin approves a stale request | Approver must echo the binding digest | `e2e: approvals` |
| Upstream changes a tool definition (rug pull, poisoned description) | Fingerprint per tool; changed tools are quarantined, hidden and blocked until an admin trusts the new fingerprint; pending approvals invalidated | `e2e: tool definition changes`, demo step 8 |
| Upstream leaks a configured secret in a result | Known secret values from the config are scrubbed from results before they reach the agent and from the audit log | `e2e: secrets`, demo step 2 |
| Upstream credential overreach | Per-client upstream credential profiles for HTTP upstreams, so a client can be given a narrower token | `e2e: secrets` (scoped credential per client), demo step 6 |
| Admin API reached by a web page (DNS rebinding, CSRF) | Host allowlist (loopback by default), Origin check, bearer tokens (no cookies), JSON content type required for writes | `e2e: identity` (DNS rebinding and cross-origin), `e2e: malformed` |
| Token guessing | 32-byte random tokens, SHA-256 hashes in config, timing-safe compare, 20 failures per minute per IP then 429 | `e2e: identity` (repeated bad tokens are throttled) |
| Malformed or oversized requests | 1 MiB body limit, JSON-RPC parse and param errors | `e2e: malformed` |
| Upstream hangs or dies | Per-call timeout, cancellation forwarded, reconnect with backoff, calls fail as `upstream_unavailable` | `e2e: upstream failures` |
| Broken policy edit | Validation before apply; last valid policy kept (or deny-all if configured) | `e2e: policy reloads` |
| Silent edits to the audit log | SHA-256 hash chain, optionally HMAC-keyed; `audit verify` reports the first bad record | `test/units.test.js` |
| Dashboard XSS from tool names, descriptions or arguments | DOM built with `textContent` only; CSP `default-src 'self'` with no inline script or style | `e2e: malformed` (CSP header), manual review |
| Admin command injection through the API | Upstream commands come only from the config file; the API can edit the policy but not the config | design |

## What ToolMarshal does not protect against

- **Anything that bypasses it.** See the enforcement boundary above.
- **Tool behaviour.** An unchanged definition does not mean unchanged behaviour. A server can do something different under the same name, description and schema. Fingerprints only detect changes to what the server *declares*.
- **Harmful content in allowed results.** ToolMarshal does not scan results for prompt injection. A result from an allowed call reaches the agent as it is, apart from secret scrubbing.
- **Secrets it does not know.** Only values configured in ToolMarshal (through `${env:...}`) are scrubbed from model-visible output. Pattern-based redaction (API key shapes, JWTs, private keys, `password=`) is applied to the audit log and reports only, because it can produce false positives.
- **A compromised admin or host.** Anyone with the admin token, the config or write access to the data directory controls the gateway.
- **Tamper-proof logging.** The audit chain is **tamper-evident, not tamper-proof**. Someone with write access to the database can rewrite the whole chain. A keyed chain (`auditKeyEnv`) means they also need the key. For stronger guarantees, export the head hash or reports to separate storage regularly.
- **Multi-instance deployments.** Approvals, grants, rate counters and concurrency counters live in one process's memory. Running several replicas behind a load balancer would give each its own counters and approvals. This beta supports one instance.
- **Durable approvals.** A restart drops pending requests and unused grants. That fails closed, but agents must retry and admins must approve again.
- **Resources and prompts.** Only tools are proxied. See [PROTOCOL_SUPPORT.md](PROTOCOL_SUPPORT.md).
- **TLS.** ToolMarshal serves plain HTTP. Put a TLS-terminating reverse proxy in front of it for anything beyond loopback.
- **Denial of service by an authenticated client.** Rate and concurrency limits help, but there is no queueing or fairness beyond them.

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md).
