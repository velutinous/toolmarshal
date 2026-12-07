# Policy reference (policyFormat 1)

A policy is a JSON file named by `policyFile` in the gateway config. ToolMarshal validates it on load, on every change to the file and before saving from the dashboard. An invalid policy is never applied: the gateway keeps the last valid one, or denies everything if `onInvalidPolicyReload` is `"deny-all"`. With no valid policy at all, every call is denied.

```json
{
  "policyFormat": 1,
  "name": "team-default",
  "default": "deny",
  "hideDeniedTools": true,
  "toolChanges": { "onNew": "trust", "onChange": "quarantine" },
  "approvals": { "requestTtlSeconds": 600, "holdSeconds": 30, "grantUses": 1, "grantTtlSeconds": 300 },
  "rules": [
    { "id": "no-secrets", "effect": "deny", "servers": ["*"], "tools": ["*"],
      "args": { "path": { "glob": "**/.env*" } } },
    { "id": "read-docs", "effect": "allow", "servers": ["files"], "tools": ["read_file", "list_files"],
      "args": { "path": { "pathWithin": "/docs" } } },
    { "id": "writes", "effect": "approve", "clients": ["agent"], "servers": ["files"], "tools": ["write_file"],
      "approval": { "approvers": ["lead-*"], "uses": 1, "grantTtlSeconds": 120 } }
  ],
  "limits": [
    { "id": "per-client", "per": "client", "rate": { "max": 120, "windowSeconds": 60 }, "concurrency": 4 }
  ]
}
```

## Top-level fields

| Field | Required | Meaning |
|---|---|---|
| `policyFormat` | yes | Must be `1`. |
| `name` | yes | Shown in the dashboard and audit log. |
| `description` | no | Free text. |
| `default` | no | `"deny"` (default) or `"approve"`: what happens when no rule matches. `"allow"` is rejected, so an unlisted call is never silently permitted. |
| `hideDeniedTools` | no | Default `true`. Tools that a client can never call (a matching deny rule with no argument constraints, or no rule at all with default deny) are left out of that client's `tools/list`. Calls are still checked either way. |
| `toolChanges.onNew` | no | `"trust"` (default) or `"quarantine"`: what happens the first time a tool is seen. `trust` is trust on first use. |
| `toolChanges.onChange` | no | `"quarantine"` (default) or `"trust"`: what happens when a known tool's definition changes. |
| `approvals` | no | Defaults for approval requests, see below. |
| `rules` | yes | Array of rules. May be empty (then everything falls to `default`). |
| `limits` | no | Array of rate and concurrency limits. |

Unknown fields are errors, so a typo cannot silently weaken a policy.

## Rules

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | Unique, `[A-Za-z0-9][A-Za-z0-9_.-]*`, max 64. Appears in decisions and the audit log. |
| `effect` | yes | `"allow"`, `"deny"` or `"approve"`. |
| `servers` | yes | Glob list over server ids. Use `["*"]` to mean every server explicitly. |
| `tools` | yes | Glob list over the upstream tool names (without the `server__` prefix). |
| `clients` | no | Glob list over client ids. Omitted means every client. |
| `args` | no | Map from argument path to a constraint. All constraints must hold for the rule to match. |
| `approval` | no | Only on `approve` rules: `approvers` (glob list over admin ids), `uses`, `grantTtlSeconds`. |
| `description` | no | Free text. |

Names in `clients` and `servers` without `*` or `?` must exist in the config; a misspelt id is an error, not a rule that never matches.

### Precedence

Precedence is fixed and does not depend on rule order:

```
deny  >  approve  >  allow  >  default
```

If any matching rule denies, the call is denied. Otherwise, if any matching rule requires approval, approval is required. Otherwise, if any rule allows, the call is allowed. Otherwise `default` applies. Rule order only decides which rule is reported when several rules with the same effect match.

### Argument paths

Keys of `args` are dotted paths into the call's `arguments` object: `"path"`, `"options.mode"`. Array indexes are not supported in paths; use `maxItems` on the array itself.

### Constraint operators

| Operator | Value | Holds when |
|---|---|---|
| `present` | boolean | the argument is present (`true`) or absent (`false`) |
| `equals` | any JSON | deep-equal |
| `oneOf` / `notOneOf` | array | equal / not equal to one of the values |
| `glob` / `notGlob` | string | string matches / does not match; `*` stays within one `/` segment, `**/` spans directories |
| `pattern` / `notPattern` | string | whole string matches / does not match the regular expression (anchored, Unicode mode, max 500 chars) |
| `minLength` / `maxLength` | integer | string length |
| `min` / `max` | number | numeric value |
| `maxItems` | integer | array length |
| `type` | JSON type | `string`, `number`, `integer`, `boolean`, `object`, `array`, `null` |
| `pathWithin` | absolute path | the value, normalised as a POSIX path (`..` resolved, `\0` rejected), is the directory or inside it |

Several operators in one constraint must all hold.

**Type mismatches fail closed.** If an operator cannot be evaluated because the argument has the wrong type (a number given to `glob`, say), the constraint is "unknown". An `allow` rule treats unknown as *no match*. A `deny` or `approve` rule treats it as a *match*. So sending `{"path": 42}` cannot slip past `"deny": {"path": {"glob": "/secrets/**"}}`. The call is also checked against the tool's own `inputSchema` before policy rules run.

**`pathWithin` is a string check, not a filesystem check.** It catches `/docs/../../etc/passwd`. It cannot know about symlinks inside the upstream's filesystem or about how the upstream resolves relative paths. Keep the upstream server's own root restriction as well.

## Approvals

When the result is `approve`, the call is held for up to `holdSeconds` while an admin decides. If nobody decides in that time, the client gets a normal tool result with `isError: true` that says approval is pending and gives the request id. When the agent retries the **identical** call (same client, server, tool and arguments, under the same policy version and tool definition) after approval, it goes through.

| Setting | Default | Meaning |
|---|---|---|
| `approvals.requestTtlSeconds` | 600 | A pending request expires after this. |
| `approvals.holdSeconds` | 30 | How long the first call waits. 0 returns "pending" at once. |
| `approvals.grantUses` / rule `approval.uses` | 1 | How many identical calls one approval covers. |
| `approvals.grantTtlSeconds` / rule `approval.grantTtlSeconds` | 300 | An unused approval expires after this. |
| rule `approval.approvers` | any admin | Glob list over admin ids allowed to decide. |

Rules for approvals:

- The approver must send back the request's `binding` digest. A stale screen cannot approve a request that has been replaced.
- Changing the policy or the tool's definition invalidates pending requests and unused grants.
- Approvals are in memory. Restarting the gateway drops them, so pending calls need a new approval (fail closed).
- Cancelling the call (client disconnect or MCP cancellation) withdraws a request that nobody else is waiting on.

## Limits

| Field | Meaning |
|---|---|
| `id` | Required, unique among limits. |
| `clients`, `servers`, `tools` | Optional glob lists. Omitted means all. |
| `per` | `"client"` (default): each client has its own bucket. `"global"`: one bucket shared by everyone. |
| `rate` | `{"max": n, "windowSeconds": s}` sliding window. |
| `concurrency` | Maximum calls in flight. |

A call must pass every limit that applies to it. Limits are checked after the policy allows the call, and their counters are in memory (one process).

## Tool-definition changes

Each tool's definition (name, title, description, input and output schema, annotations) is canonicalised and hashed. ToolMarshal keeps every definition it has seen and a list of changes with a structural diff.

- A quarantined tool is hidden from `tools/list` and every call to it is denied.
- An admin reviews the diff in the dashboard (Changes view) and trusts the new definition. The request must echo the fingerprint, so a definition that changed again in the meantime cannot be trusted by accident.
- Trusting a definition does not re-approve pending calls; they need a new approval.

A matching fingerprint only means the *definition* is the same. The server can change what the tool *does* without changing its definition, and ToolMarshal cannot detect that.

## Testing a policy

- Dashboard, **Simulate** view: pick a client, tool and arguments and see every stage of the decision with the rule trace. You can simulate an unsaved draft.
- CLI: `toolmarshal simulate -c config.json --client agent --tool files__write_file --args '{"path":"/docs/a.md"}'`. Exit code 0 = allow, 3 = approve, 2 = deny.
- `toolmarshal validate -c config.json [--policy draft.json]`.
