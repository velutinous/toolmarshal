# Protocol support matrix

ToolMarshal 0.1.0-beta.1 is built on the official TypeScript SDK, `@modelcontextprotocol/sdk` 1.32.2.

## Protocol versions

| Version | Status |
|---|---|
| 2025-11-25 | Supported and tested (negotiated by the SDK client, Inspector and the reference filesystem server in the interop run) |
| 2025-06-18, 2025-03-26, 2024-11-05 | Accepted through SDK version negotiation; not separately tested |
| 2026-07-28 (stateless) | **Not supported.** The official SDKs (v1 1.32.2 and v2 2.4.0, checked 2026-12-07) still negotiate 2025-11-25 at most. ToolMarshal will follow once the SDK supports it. |

## Transports

| Side | Transport | Status |
|---|---|---|
| Clients to ToolMarshal | Streamable HTTP (`POST/GET/DELETE /mcp`, stateful sessions) | Supported, tested |
| Clients to ToolMarshal | stdio, through `toolmarshal bridge` (stdio to Streamable HTTP) | Supported, tested |
| Clients to ToolMarshal | HTTP+SSE (the 2024-11-05 transport) | Not supported |
| ToolMarshal to servers | stdio (process spawned from the config) | Supported, tested |
| ToolMarshal to servers | Streamable HTTP, with static headers or per-client credential profiles | Supported, tested |
| ToolMarshal to servers | HTTP+SSE | Not supported |
| ToolMarshal to servers | OAuth authorization flows | Not supported; use static credentials in headers |

## Features

| Feature | Status |
|---|---|
| `tools/list`, `tools/call` | Proxied, with policy enforcement |
| `notifications/tools/list_changed` | Consumed from upstreams (re-fetch and fingerprint) and `list_changed` is sent to every connected client when an upstream list or a quarantine state changes |
| Cancellation (`notifications/cancelled`, client disconnect) | Forwarded to the upstream call; withdraws a pending approval nobody else waits on |
| Timeouts | Per-server connect and call timeouts |
| `structuredContent`, `outputSchema` | Passed through; part of the fingerprint |
| Tool annotations | Passed through; part of the fingerprint; never used for decisions |
| Resources, resource templates, subscriptions | Not proxied |
| Prompts | Not proxied |
| Sampling, elicitation, roots (server-to-client requests) | Not proxied |
| Progress notifications | Not forwarded |
| Logging (`logging/setLevel`, log messages) | Not proxied; the last lines of an upstream's stderr are kept for status reporting |
| Completions | Not proxied |
| Tasks (experimental) | Not supported |

## Naming

Tools are exposed as `<server>__<tool>`, where `<server>` is the id in the config. Server ids may contain letters, digits, `_` and `-` but not `__`. Tool names from upstreams are passed through unchanged after the prefix. A tool name that would make the combined name longer than 128 characters is still exposed, but some clients may reject it.
