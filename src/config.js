// Gateway configuration: listener, identities, upstream servers, data directory.
//
// Deliberately separate from the policy. The policy can be edited from the dashboard;
// the configuration cannot. In particular the commands ToolMarshal spawns for stdio
// upstreams come only from this file, never from an API call (see the MCP security
// best practices on stdio proxies spawning commands).
import { readFileSync } from 'node:fs';
import { dirname, resolve, isAbsolute } from 'node:path';

const ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/;
const HASH_RE = /^sha256:[0-9a-f]{64}$/;

export class ConfigError extends Error {
  constructor(errors) {
    super('Invalid configuration:\n' + errors.map((e) => `  - ${e}`).join('\n'));
    this.errors = errors;
  }
}

/** Replace ${env:NAME} references. Missing variables are errors (fail closed). */
function interpolate(value, path, errors, secrets, env) {
  if (typeof value !== 'string') return value;
  return value.replace(/\$\{env:([A-Za-z_][A-Za-z0-9_]*)\}/g, (_, name) => {
    const v = env[name];
    if (v === undefined || v === '') { errors.push(`${path}: environment variable ${name} is not set`); return ''; }
    secrets.push({ value: v, label: name });
    return v;
  });
}

function isObj(v) { return v && typeof v === 'object' && !Array.isArray(v); }

export function loadConfig(file, env = process.env) {
  let raw;
  try { raw = JSON.parse(readFileSync(file, 'utf8')); } catch (e) { throw new ConfigError([`${file}: ${e.message}`]); }
  return parseConfig(raw, { baseDir: dirname(resolve(file)), env });
}

export function parseConfig(raw, { baseDir = process.cwd(), env = process.env } = {}) {
  const errors = [];
  const secrets = [];
  if (!isObj(raw)) throw new ConfigError(['configuration must be a JSON object']);
  if (raw.configFormat !== 1) errors.push('configFormat: must be 1');
  const rel = (p) => (isAbsolute(p) ? p : resolve(baseDir, p));
  const listen = { host: '127.0.0.1', port: 7410, ...(raw.listen || {}) };
  if (!Number.isInteger(listen.port) || listen.port < 0 || listen.port > 65535) errors.push('listen.port: must be 0-65535');
  if (typeof listen.host !== 'string') errors.push('listen.host: must be a string');
  if (listen.allowedHosts !== undefined && !(Array.isArray(listen.allowedHosts) && listen.allowedHosts.every((h) => typeof h === 'string'))) {
    errors.push('listen.allowedHosts: must be an array of host[:port] strings');
  }
  const loopback = ['127.0.0.1', '::1', 'localhost'].includes(listen.host);
  if (!loopback && !listen.allowedHosts) errors.push('listen.allowedHosts: required when listening on a non-loopback address (DNS-rebinding protection)');

  const identities = (section, kind) => {
    const out = {};
    const src = raw[section];
    if (!isObj(src)) { errors.push(`${section}: required object of ${kind} ids`); return out; }
    for (const [id, c] of Object.entries(src)) {
      if (!ID_RE.test(id)) { errors.push(`${section}.${id}: invalid id (letters, digits, "_" and "-", max 48)`); continue; }
      if (!isObj(c)) { errors.push(`${section}.${id}: must be an object`); continue; }
      let hash = c.tokenHash;
      if (c.tokenHashEnv) hash = env[c.tokenHashEnv];
      if (typeof hash !== 'string' || !HASH_RE.test(hash)) {
        errors.push(`${section}.${id}: tokenHash must be "sha256:<64 hex>" (generate with: toolmarshal token ${id})`);
        continue;
      }
      out[id] = { id, tokenHash: hash, description: typeof c.description === 'string' ? c.description : '' };
    }
    return out;
  };
  const clients = identities('clients', 'client');
  const admins = identities('admins', 'admin');
  for (const id of Object.keys(clients)) if (admins[id]) errors.push(`admins.${id}: an id cannot be both a client and an admin`);
  const allHashes = [...Object.values(clients), ...Object.values(admins)].map((i) => i.tokenHash);
  if (new Set(allHashes).size !== allHashes.length) errors.push('clients/admins: two identities share the same token');

  const servers = {};
  if (!isObj(raw.servers) || Object.keys(raw.servers).length === 0) errors.push('servers: at least one upstream server is required');
  for (const [id, s] of Object.entries(isObj(raw.servers) ? raw.servers : {})) {
    const p = `servers.${id}`;
    if (!ID_RE.test(id) || id.includes('__')) { errors.push(`${p}: invalid id (letters, digits, "_" and "-", no "__")`); continue; }
    if (!isObj(s)) { errors.push(`${p}: must be an object`); continue; }
    const timeouts = { connectMs: 15000, callMs: 60000, ...(s.timeouts || {}) };
    for (const k of ['connectMs', 'callMs']) {
      if (!Number.isInteger(timeouts[k]) || timeouts[k] < 100 || timeouts[k] > 3_600_000) errors.push(`${p}.timeouts.${k}: must be 100..3600000`);
    }
    const base = { id, transport: s.transport, description: typeof s.description === 'string' ? s.description : '', timeouts, credentialProfiles: {} };
    if (s.transport === 'stdio') {
      if (typeof s.command !== 'string' || !s.command) errors.push(`${p}.command: required for stdio`);
      if (s.args !== undefined && !(Array.isArray(s.args) && s.args.every((a) => typeof a === 'string'))) errors.push(`${p}.args: must be an array of strings`);
      const envOut = {};
      for (const [k, v] of Object.entries(isObj(s.env) ? s.env : {})) envOut[k] = interpolate(String(v), `${p}.env.${k}`, errors, secrets, env);
      Object.assign(base, { command: s.command, args: (s.args || []).map(String), cwd: s.cwd ? rel(s.cwd) : baseDir, env: envOut });
      base.credentialProfiles.default = {};
      if (s.clientCredentials) errors.push(`${p}.clientCredentials: only supported for http upstreams (one stdio process is shared)`);
    } else if (s.transport === 'http') {
      let url;
      try { url = new URL(s.url); } catch { errors.push(`${p}.url: must be an absolute http(s) URL`); }
      if (url && !['http:', 'https:'].includes(url.protocol)) errors.push(`${p}.url: must be http or https`);
      const headers = (obj, path) => {
        const out = {};
        for (const [k, v] of Object.entries(isObj(obj) ? obj : {})) {
          if (!/^[A-Za-z0-9-]+$/.test(k)) errors.push(`${path}.${k}: invalid header name`);
          out[k] = interpolate(String(v), `${path}.${k}`, errors, secrets, env);
        }
        return out;
      };
      Object.assign(base, { url: s.url });
      base.credentialProfiles.default = { headers: headers(s.headers, `${p}.headers`) };
      for (const [cid, cred] of Object.entries(isObj(s.clientCredentials) ? s.clientCredentials : {})) {
        if (!clients[cid]) errors.push(`${p}.clientCredentials.${cid}: unknown client`);
        base.credentialProfiles[cid] = { headers: headers(cred?.headers, `${p}.clientCredentials.${cid}.headers`) };
      }
    } else {
      errors.push(`${p}.transport: must be "stdio" or "http" (other transports are not supported)`);
      continue;
    }
    servers[id] = base;
  }

  if (typeof raw.policyFile !== 'string') errors.push('policyFile: required path to the policy JSON');
  const dataDir = rel(typeof raw.dataDir === 'string' ? raw.dataDir : './data');
  const auditKey = raw.auditKeyEnv ? env[raw.auditKeyEnv] : undefined;
  if (raw.auditKeyEnv && !auditKey) errors.push(`auditKeyEnv: environment variable ${raw.auditKeyEnv} is not set`);
  if (auditKey) secrets.push({ value: auditKey, label: raw.auditKeyEnv });
  const onInvalidReload = raw.onInvalidPolicyReload || 'keep-last-valid';
  if (!['keep-last-valid', 'deny-all'].includes(onInvalidReload)) errors.push('onInvalidPolicyReload: must be "keep-last-valid" or "deny-all"');
  const knownKeys = ['$schema', 'configFormat', 'listen', 'dataDir', 'policyFile', 'clients', 'admins', 'servers', 'auditKeyEnv', 'onInvalidPolicyReload', 'storeArguments'];
  for (const k of Object.keys(raw)) if (!knownKeys.includes(k)) errors.push(`${k}: unknown field`);
  const storeArguments = raw.storeArguments ?? 'redacted';
  if (!['redacted', 'none'].includes(storeArguments)) errors.push('storeArguments: must be "redacted" or "none"');
  if (errors.length) throw new ConfigError(errors);
  return {
    listen, clients, admins, servers, dataDir,
    policyFile: rel(raw.policyFile), auditKey, onInvalidReload, storeArguments, secrets,
  };
}

/** Which credential profile a client uses for a server. */
export function credentialProfileFor(server, clientId) {
  if (server.credentialProfiles[clientId]) return clientId;
  return 'default';
}
