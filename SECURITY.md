# Security policy

ToolMarshal is a security tool, so reports about it are especially welcome.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.0-beta.1 (latest beta) | yes |

Only the latest beta receives fixes until 1.0.

## Reporting a vulnerability

Please report privately through GitHub: **Security** tab of this repository → **Report a vulnerability** ([direct link](https://github.com/velutinous/toolmarshal/security/advisories/new)). Do not open a public issue.

Include the version, your configuration and policy with tokens and credentials removed, and steps to reproduce. You should get an acknowledgement within 7 days. This is a small project maintained in spare time, so a fix can take longer; you will be kept informed and credited in the advisory unless you prefer not to be.

## In scope

- A call that the policy should deny or hold for approval but that reaches the upstream.
- Reusing, replaying or modifying an approved call without a new approval.
- A changed tool definition that is not quarantined, or a quarantined tool that can be called.
- Bypassing authentication, or acting as another client or admin.
- Configured secrets reaching model-visible output or the audit log.
- Audit records changed without `audit verify` noticing (for a chain the attacker does not hold the key for).
- XSS, CSRF or DNS rebinding against the dashboard or admin API.

## Out of scope

The limits documented in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), for example traffic that does not pass through ToolMarshal, behaviour changes that do not change a tool's definition, or an attacker with write access to the host.
