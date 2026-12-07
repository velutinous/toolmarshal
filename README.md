# ToolMarshal

**A policy gateway for MCP tools.** ToolMarshal sits between your MCP client and your MCP servers and decides, call by call, what an agent may do:

- **allow, deny or require approval**, with rules that look at the **arguments**, not just the tool name;
- **human approvals bound to the exact call**: same client, tool, arguments, policy version and tool definition, single-use by default;
- **tool-definition change detection**: a tool whose description or schema changes is quarantined until someone reviews the diff;
- **a tamper-evident audit trail** (hash-chained, optionally HMAC-keyed) with redacted exports;
- a **dashboard** for servers, tools, pending approvals, live decisions, definition changes, the policy editor, a decision simulator and audit search.

> **Status: beta (0.1.0-beta.1).** It works end to end and has a test suite, but it is new, single-instance, and has not had an external security review. Read [the limitations](#limitations) before relying on it.

**[Try the dashboard demo in your browser](https://velutinous.github.io/toolmarshal/demo/)**: the real dashboard on data recorded from `npm run demo`. It is a static page; no gateway runs there. Or run `npm run demo` locally for the full scripted walkthrough ([transcript](docs/DEMO.md)).

![A walkthrough of the dashboard: approving a held call, reviewing a changed tool definition, simulating a path-traversal attempt and verifying the audit chain](docs/demo.gif)

## Why

MCP clients usually give you a choice per tool: always allow, always ask, or never. Real permissions depend on the arguments: "read files, but only under `/docs`", "post to Slack, but only to `#deploys`", "write anything, but a human looks first". Requests for argument-level rules come up repeatedly (for example anthropics/claude-code [#18016](https://github.com/anthropics/claude-code/issues/18016), [#29454](https://github.com/anthropics/claude-code/issues/29454), [#48282](https://github.com/anthropics/claude-code/issues/48282)). Separately, MCP servers can change a tool's description or schema at any time, and nothing in the protocol tells the client that the tool it approved yesterday is not the tool it is calling today ([modelcontextprotocol#3452](https://github.com/modelcontextprotocol/modelcontextprotocol/issues/3452)).

The bigger MCP gateways focus on routing, authentication and observability. ToolMarshal is small, self-hosted and focused on one job: an explainable, fail-closed decision for every tool call. See [docs/RESEARCH.md](docs/RESEARCH.md) for the comparison and sources.

## How it works

```
MCP client ──(client token)──▶ ToolMarshal ──(its own credentials)──▶ MCP servers
                                  │
             identity → tool exists → definition reviewed → arguments valid
             → policy rules → limits → approval → forward → scrub secrets → audit
```

Tools are exposed as `<server>__<tool>`, for example `files__write_file`. Identity comes only from the client's bearer token; what a client says about itself is recorded but never trusted. Every stage of the decision is visible in the dashboard and in the simulator. More in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

A policy looks like this:

```json
{
  "policyFormat": 1,
  "name": "team",
  "default": "deny",
  "rules": [
    { "id": "no-secrets", "effect": "deny", "servers": ["*"], "tools": ["*"],
      "args": { "path": { "glob": "**/.env*" } } },
    { "id": "read-docs", "effect": "allow", "servers": ["files"], "tools": ["read_*", "list_*"],
      "args": { "path": { "pathWithin": "/srv/docs" } } },
    { "id": "writes", "effect": "approve", "servers": ["files"], "tools": ["write_file", "edit_file"] }
  ]
}
```

Precedence is fixed: **deny > approve > allow > default**, whatever the rule order. The default can be `deny` or `approve`, never `allow`. Full reference: [docs/POLICY.md](docs/POLICY.md).

## Quick start

Requires **Node.js 22.13 or newer**.

```sh
# install the release package (it is not on the npm registry yet):
npm install -g https://github.com/velutinous/toolmarshal/releases/download/v0.1.0-beta.1/toolmarshal-0.1.0-beta.1.tgz

# or run from source:
git clone https://github.com/velutinous/toolmarshal && cd toolmarshal && npm ci
npm run demo          # the scripted demo: nothing to configure, nothing downloaded
```

Check the download against `SHA256SUMS.txt` on the release page. Then set up your own gateway:

```sh
toolmarshal init my-gateway        # from source: node src/cli.js init my-gateway
cd my-gateway
toolmarshal serve
```

`init` writes a config that runs the official filesystem MCP server on `./workspace`, a starter policy (reads allowed, writes need approval) and two tokens in `tokens.local.txt`. Then:

1. Open `http://127.0.0.1:7410/ui/` and sign in with the **admin** token.
2. Connect your MCP client to `http://127.0.0.1:7410/mcp` with `Authorization: Bearer <agent token>`. For Claude Code:
   ```sh
   claude mcp add --transport http toolmarshal http://127.0.0.1:7410/mcp \
     --header "Authorization: Bearer <agent token>"
   ```
   For clients that only launch stdio servers, use the bridge: `TOOLMARSHAL_TOKEN=<agent token> toolmarshal bridge --url http://127.0.0.1:7410/mcp`.
3. Ask the agent to write a file. The call waits for you in **Approvals**; approve it and the agent's call (or its retry) goes through.

More clients and upstream examples: [docs/INTEGRATION.md](docs/INTEGRATION.md).

## The dashboard

| | |
|---|---|
| ![Approvals](docs/screenshots/approvals.png) **Approvals**: the exact arguments, the rule that asked, the binding the approval covers. | ![Changes](docs/screenshots/changes.png) **Changes**: a tool's description and schema changed; it stays quarantined until reviewed. |
| ![Simulate](docs/screenshots/simulate.png) **Simulate**: every stage of a decision and every rule's verdict, also for an unsaved draft. | ![Audit](docs/screenshots/audit.png) **Audit**: search, chain verification, JSON/CSV/Markdown exports. |

Also: **Decisions** (live feed), **Tools** (catalogue with state and fingerprints), **Policy** (editor with validation and version history). The dashboard is plain HTML and JavaScript with a strict Content Security Policy and no third-party code.

## Command line

```
toolmarshal init [dir]                 create a starter config, policy and tokens
toolmarshal serve [-c config.json]     run the gateway, admin API and dashboard
toolmarshal validate [-c config.json] [--policy file]
toolmarshal simulate -c config.json --client ID --tool SERVER__TOOL [--args JSON]
toolmarshal token <id>                 generate a token and the hash for the config
toolmarshal audit verify [-c config.json]
toolmarshal audit export [-c config.json] [--format json|csv|md] [--since ISO]
toolmarshal bridge --url http://127.0.0.1:7410/mcp      (reads TOOLMARSHAL_TOKEN)
```

`simulate` exits 0 for allow, 3 for approve and 2 for deny, so it can gate a policy change in CI.

## Configuration

The gateway config (`toolmarshal.config.json`) holds what the dashboard must not be able to change: listeners, identities (token **hashes** only), upstream servers and their credentials. The policy is a separate file that admins can edit live.

```json
{
  "configFormat": 1,
  "listen": { "host": "127.0.0.1", "port": 7410 },
  "dataDir": "./data",
  "policyFile": "./policy.json",
  "auditKeyEnv": "TOOLMARSHAL_AUDIT_KEY",
  "clients": { "agent": { "tokenHash": "sha256:..." }, "ci-bot": { "tokenHashEnv": "CI_BOT_TOKEN_HASH" } },
  "admins":  { "lead-sam": { "tokenHash": "sha256:..." } },
  "servers": {
    "files":   { "transport": "stdio", "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2.4.2", "/srv/docs"] },
    "tickets": { "transport": "http", "url": "https://mcp.internal.example/mcp",
                 "headers": { "Authorization": "Bearer ${env:TICKETS_TOKEN}" },
                 "clientCredentials": { "ci-bot": { "headers": { "Authorization": "Bearer ${env:TICKETS_RO_TOKEN}" } } } }
  }
}
```

- `${env:NAME}` values are read at start-up; a missing one stops the gateway. Each is registered as a secret and scrubbed from anything the model sees and from the audit log.
- Listening on anything other than loopback requires `listen.allowedHosts` (DNS-rebinding protection). Put a TLS reverse proxy in front for remote access.
- `onInvalidPolicyReload`: `keep-last-valid` (default) or `deny-all`. `storeArguments`: `redacted` (default) or `none`.

More examples in [examples/](examples/).

## Run in a container

```sh
docker build -t toolmarshal .
docker run --rm -p 127.0.0.1:7410:7410 \
  -v "$PWD/my-gateway:/config:ro" -v toolmarshal-data:/data \
  toolmarshal serve -c /config/toolmarshal.config.json
```

The image runs as a non-root user. Inside a container the gateway must listen on `0.0.0.0`, so the config needs `"listen": {"host": "0.0.0.0", "port": 7410, "allowedHosts": ["127.0.0.1:7410", "localhost:7410"]}` and `"dataDir": "/data"`. Mount the config directory read-write instead if you want to save policy edits from the dashboard. See [examples/docker-compose.yml](examples/docker-compose.yml).

## What is implemented, tested and not done

| Capability | State |
|---|---|
| Allow / deny / approve rules on client, server, tool and arguments; fixed precedence; default deny | Implemented, unit and end-to-end tested |
| Rate and concurrency limits, per client or global | Implemented, tested |
| Approvals bound to client, server, tool, arguments, policy version and definition; single-use or bounded; expiry; cancellation; replay and modified-argument rejection | Implemented, tested |
| Tool fingerprinting, diff history, quarantine on change, review in the dashboard | Implemented, tested |
| Hash-chained audit log, optional HMAC key, verification, redacted reports | Implemented, tested |
| Known-secret scrubbing from model-visible results; per-client upstream credentials | Implemented, tested |
| Policy validation, live reload, last-valid fallback, simulator | Implemented, tested |
| Streamable HTTP clients; stdio clients through the bridge; stdio and Streamable HTTP upstreams | Implemented, tested |
| MCP Inspector CLI, Claude Code (connection), official filesystem server | Interop-tested, see [docs/INTEGRATION.md](docs/INTEGRATION.md) |
| Claude Desktop, Cursor, VS Code and other clients | Not tested |
| Claude Code making tool calls through ToolMarshal in a model-driven session | Not tested (health check only) |
| MCP 2026-07-28 (stateless) revision | Not supported until the official SDK supports it |
| Resources, prompts, sampling, elicitation, progress | Not proxied |
| Durable approvals, multiple replicas, OAuth to upstreams, TLS | Not implemented ([roadmap](#roadmap)) |

## Test evidence

- `npm test`: 71 tests: 24 unit tests, 45 end-to-end tests, a check of the example files and a check of the static demo's path normaliser. The end-to-end tests drive real MCP sessions through the gateway against a stdio and an HTTP upstream. Covers allowed and denied calls, argument-validation failures, spoofed identities, expired, replayed and modified approvals, definition changes, concurrency, upstream outages and reconnection, cancellation, policy reloads, secret redaction and malformed messages. CI runs it on Node 22 and 24.
- `node test/interop/run.mjs`: third-party interop (Inspector CLI, Claude Code health check, official filesystem server, stdio bridge). Latest results: [docs/interop-results.json](docs/interop-results.json).
- `npm run demo`: the scripted demo; transcript in [docs/DEMO.md](docs/DEMO.md).
- [Static dashboard demo](https://velutinous.github.io/toolmarshal/demo/) on GitHub Pages, rebuilt with `npm run pages` (it records the demo's admin API responses; the simulator there runs the real policy engine in the browser).

## Limitations

- **ToolMarshal only controls calls that go through it.** If the agent can reach the same servers, a shell or the network some other way, the policy does not apply there. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
- **An unchanged definition does not prove unchanged behaviour.** Fingerprints detect changes to what a server declares, not to what it does.
- **The audit log is tamper-evident, not tamper-proof.** Someone with write access to the database (and the key, if one is set) can rewrite it. Export reports or the chain head elsewhere if you need more.
- **Single instance.** Approvals and limit counters are in memory; a restart drops pending approvals (fail closed), and replicas would not share state.
- **Only known secrets are scrubbed** from results. Pattern-based redaction is applied to logs only.
- **Tools only**; no TLS; no OAuth to upstreams; protocol up to 2025-11-25.
- Beta software with no external security review.

## Roadmap

Bounded, in rough order. None of this is implemented yet.

1. Optional persistence of approvals and grants (SQLite), so a restart does not drop them.
2. Approval notifications (webhook) so approvers do not have to watch the dashboard.
3. Signed policy bundles and a `toolmarshal policy diff` command for review in pull requests.
4. MCP 2026-07-28 support once the official SDK ships it.
5. Resources and prompts passthrough with the same policy model.
6. OAuth client support for upstream servers.

## Documentation

[Policy reference](docs/POLICY.md) · [Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Protocol support](docs/PROTOCOL_SUPPORT.md) · [Integration guide](docs/INTEGRATION.md) · [Demo](docs/DEMO.md) · [Research and sources](docs/RESEARCH.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

## Licence

Apache License 2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
