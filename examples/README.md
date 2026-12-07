# Examples

- `toolmarshal.config.json`: a gateway with a stdio upstream (the official filesystem server) and an HTTP upstream with a narrower credential for one client. Token hashes come from environment variables; create them with `toolmarshal token <id>`.
- `policy.json`: a team policy: free reads, approved writes, credential files and moves denied, per-client and global limits.
- `docker-compose.yml`: running the gateway in a container.

Check a policy against a config before using it:

```sh
toolmarshal validate -c examples/toolmarshal.config.json --policy examples/policy.json
```

That needs the environment variables the config references. The test suite validates both files with placeholder values (`test/examples.test.js`).
