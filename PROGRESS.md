# Progress

## Current objective

0.1.0-beta.1 is published (2026-12-09). Now: collect feedback and interop reports for more MCP clients.

## Done

- Published 2026-12-09: [release v0.1.0-beta.1](https://github.com/velutinous/toolmarshal/releases/tag/v0.1.0-beta.1) (pre-release). The "Release assets" workflow passed and attached `toolmarshal-0.1.0-beta.1.tgz` and `SHA256SUMS.txt`; the downloaded package matches its checksum. CI and the Pages demo pass on main.
- Research: MCP 2025-11-25 and 2026-07-28 spec and security guidance, official SDKs, six gateways and scanners, user complaints. Sources in [docs/RESEARCH.md](docs/RESEARCH.md).
- Name check and decision (ToolMarshal; "toolgate" is taken on npm and GitHub).
- Gateway: Streamable HTTP endpoint, stdio bridge, stdio and HTTP upstreams, per-client upstream credentials.
- Policy engine (format 1): argument constraints, fixed precedence, fail-closed defaults, validation, live reload, simulator.
- Approvals bound to client, server, tool, arguments, policy version and tool fingerprint.
- Tool fingerprints, diff history, quarantine and review.
- Hash-chained audit log (optional HMAC), verifier, redacted reports.
- Dashboard and CLI.
- Tests, demo, interop run, Docker image, CI workflow, docs, examples, templates, licence notices.
- Static dashboard demo for GitHub Pages (`npm run pages`), demo video and GIF.

## Decisions

| Date | Decision | Why |
|---|---|---|
| 2026-12-07 | Name: ToolMarshal | "toolgate" is taken on npm (an MCP approval middleware) and by several GitHub MCP proxies |
| 2026-12-07 | Node 22 ESM, official TypeScript SDK v1 (1.32.2), node:sqlite | Reference protocol behaviour; no native build step; v2 SDK does not add 2026-07-28 support yet |
| 2026-12-07 | Fixed precedence deny > approve > allow > default; no allow-by-default | Rule order mistakes cannot open holes |
| 2026-12-07 | Approval pending is returned as an `isError` tool result, retry with identical arguments | Clients show it to the model and user instead of dropping a protocol error |
| 2026-12-07 | Approvals and limit counters in memory; one instance | Simplicity for the beta; restart fails closed; documented in the threat model |
| 2026-12-07 | Upstream commands only from the config file | MCP security guidance on proxies that spawn stdio servers |
| 2026-12-07 | Apache-2.0 | Patent grant; common for security infrastructure |
| 2026-12-07 | Not published to the npm registry | A new external account commitment; the release tarball installs with `npm install -g <url>` |
| 2026-12-07 | Release assets are built by a GitHub workflow from the tagged source | Reproducible from the tag, tested before upload, no hand-built files |
| 2026-12-07 | Static Pages demo answers the dashboard's API from a recording and runs the real policy engine in the browser | A visitor can try the dashboard without a server, and the page says plainly that no gateway runs there |

## Test results (2026-12-07, Node 22.23.5, Linux)

- `npm test`: 71 of 71 passed (24 unit, 45 end-to-end, 1 examples, 1 Pages path normaliser).
- `node test/interop/run.mjs`: all checks passed; see [docs/interop-results.json](docs/interop-results.json). Claude Code: connection health check only.
- `npm run demo`: all nine steps behave as described; transcript in [docs/DEMO.md](docs/DEMO.md).
- `npm pack` and a clean install from the tarball: `toolmarshal --version`, `init`, `validate`, `serve` (dashboard and admin API answered).
- Docker: image built from the Dockerfile (dependencies copied in locally, because this build machine's network blocks the npm registry inside Docker; CI runs the real `npm ci` build), container starts, `/healthz` answers, runs as user `node`.
- Static demo: loaded under a sub-path in Chromium with no console errors; approve, change review, simulator, audit search and verify work.

- GitHub CI run 1 on main (2026-12-07): all five jobs passed (tests on Node 22 and 24 on Ubuntu and Node 22 on macOS, 71 of 71; interop; package and container build).
- GitHub Pages: https://velutinous.github.io/toolmarshal/ deployed by the Pages workflow and opened in Chrome.

## Not done / unverified

- Clients other than Inspector CLI, Claude Code (health check) and the SDK client are untested.
- No external security review.

## Blockers

None.

## Next concrete action

Collect interop reports for more MCP clients. Nothing is running in the background.
