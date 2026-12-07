# Contributing

Thanks for helping. Bug reports, interop reports for clients we have not tested, and focused pull requests are all welcome.

## Development

Requires Node.js 22.13 or newer. No build step.

```sh
npm ci
npm test              # unit and end-to-end tests (about a minute)
npm run demo          # scripted walkthrough
npm run interop       # third-party interop; downloads pinned packages with npx
```

Run a single file with `node --test test/policy.test.js`.

## Ground rules

- **Fail closed.** If the gateway cannot decide (invalid policy, unknown tool, schema it cannot compile, constraint it cannot evaluate), the answer is deny. Changes that open a path when something goes wrong will not be merged.
- **Every behaviour change comes with a test.** Decision logic belongs in `test/policy.test.js`; anything that crosses the protocol belongs in `test/e2e.test.js`, which drives real MCP sessions.
- **Do not weaken or skip existing tests** to make a change pass.
- **Upstream data is untrusted.** Tool names, descriptions, schemas and results come from servers that may be hostile. The dashboard builds the DOM with `textContent` only; keep it that way, and keep the CSP free of `unsafe-inline`.
- **Keep dependencies few.** A new runtime dependency needs a strong reason. Run `npm run notices` after changing dependencies.
- **Be precise in docs.** Say what is tested and what is not. Do not describe a client or transport as supported until there is a test or an interop run for it.

## Pull requests

Keep them small and focused, describe the behaviour change, and update `CHANGELOG.md` under an "Unreleased" heading. CI must pass.

## Reporting security issues

Please do not open public issues for vulnerabilities. See [SECURITY.md](SECURITY.md).

## Licence

By contributing you agree that your contributions are licensed under the Apache License 2.0, as described in section 5 of the licence.
