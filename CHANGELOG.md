# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [0.1.0-beta.1] - 2026-12-07

First public beta.

### Added

- MCP gateway over Streamable HTTP, with a stdio bridge (`toolmarshal bridge`) for stdio-only clients.
- Upstream servers over stdio (commands from the config file only) and Streamable HTTP, with per-client credential profiles.
- Policy format 1: allow, deny and approve rules scoped by client, server and tool, with argument constraints (`equals`, `oneOf`, `notOneOf`, `glob`, `notGlob`, `pattern`, `notPattern`, `minLength`, `maxLength`, `min`, `max`, `maxItems`, `type`, `present`, `pathWithin`). Fixed precedence deny > approve > allow > default; default deny or approve only; type mismatches fail closed.
- Argument validation against each tool's `inputSchema` before policy evaluation.
- Rate and concurrency limits, per client or global.
- Human approvals bound to client, server, tool, arguments, policy version and tool fingerprint; single-use by default, bounded multi-use grants, expiry, cancellation, approver restrictions and binding echo.
- Tool-definition fingerprints, change history with structural diffs, quarantine of changed tools, review and trust in the dashboard.
- Hash-chained audit log in SQLite, optional HMAC key, `toolmarshal audit verify`, redacted JSON, CSV and Markdown reports.
- Scrubbing of configured secrets from model-visible results; pattern-based redaction in logs and reports.
- Policy validation, live reload with last-valid or deny-all fallback, atomic saves, version history, decision simulator (dashboard and CLI).
- Dashboard: overview, approvals, live decisions, tools, changes, policy editor, simulator, audit search and exports.
- CLI: `init`, `serve`, `validate`, `simulate`, `token`, `audit verify`, `audit export`, `bridge`.
- Demo with two demo upstreams; interop script for the MCP Inspector CLI, Claude Code and the official filesystem server.
- Static dashboard demo on GitHub Pages, release workflow that builds and checksums the package.
- Dockerfile, CI on Node 22 and 24, examples, threat model, protocol support matrix, integration guide.

### Known limitations

See the README. In short: tools only; protocol versions up to 2025-11-25; one instance; approvals are not persisted across restarts.

[0.1.0-beta.1]: https://github.com/velutinous/toolmarshal/releases/tag/v0.1.0-beta.1
