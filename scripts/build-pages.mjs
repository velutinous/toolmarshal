#!/usr/bin/env node
// Builds the static GitHub Pages site in ./site:
//   site/index.html        project page with the demo transcript
//   site/demo/             the real dashboard (ui/) running on data recorded from the demo
//
// It runs `node demo/run-demo.mjs --serve`, reads every admin API response the dashboard
// needs, and saves them as site/demo/fixtures.json. Nothing in the static site talks to a
// server: pages/static-api.js answers the dashboard's /api requests from the recording and
// runs the real policy engine (src/policy.js) in the browser for the simulator.
//
//   node scripts/build-pages.mjs
import { spawn } from 'node:child_process';
import { mkdirSync, rmSync, readFileSync, writeFileSync, cpSync, readdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const OUT = join(ROOT, 'site');
const PORT = Number(process.env.PAGES_PORT || 7499);
const base = `http://127.0.0.1:${PORT}`;

// 1. run the demo and wait for the dashboard line
const proc = spawn(process.execPath, [join(ROOT, 'demo', 'run-demo.mjs'), '--serve'], { env: { ...process.env, PORT: String(PORT) }, stdio: ['ignore', 'pipe', 'inherit'] });
let transcript = '';
const token = await new Promise((resolve, reject) => {
  const t = setTimeout(() => reject(new Error('demo did not start within 120s')), 120000);
  proc.stdout.on('data', (b) => {
    transcript += String(b);
    const m = /admin token: (tm_[A-Za-z0-9_-]+)/.exec(transcript);
    if (m) { clearTimeout(t); resolve(m[1]); }
  });
  proc.on('exit', (c) => reject(new Error(`demo exited with ${c}`)));
});
const get = async (path) => {
  const r = await fetch(base + path, { headers: { authorization: `Bearer ${token}` } });
  if (!r.ok) throw new Error(`${path}: HTTP ${r.status}`);
  return r.headers.get('content-type')?.includes('json') ? r.json() : r.text();
};

try {
  // 2. record
  const fx = { recordedAt: new Date().toISOString(), get: {} };
  for (const p of ['/api/whoami', '/api/overview', '/api/tools', '/api/tools/changes', '/api/policy', '/api/policy/versions', '/api/approvals', '/api/decisions', '/api/audit?limit=1000', '/api/audit/verify']) {
    fx.get[p] = await get(p);
  }
  for (const v of fx.get['/api/policy/versions'].versions) fx.get[`/api/policy/version?v=${encodeURIComponent(v.version)}`] = await get(`/api/policy/version?v=${encodeURIComponent(v.version)}`);
  const fps = new Set();
  for (const t of fx.get['/api/tools'].tools) { fps.add(t.currentFingerprint); if (t.trustedFingerprint) fps.add(t.trustedFingerprint); }
  for (const c of fx.get['/api/tools/changes'].changes) { if (c.before_fp) fps.add(c.before_fp); if (c.after_fp) fps.add(c.after_fp); }
  fx.definitions = {};
  for (const fp of fps) fx.definitions[fp] = (await get(`/api/tools/definition?fingerprint=${encodeURIComponent(fp)}`)).definition;
  fx.reports = { json: JSON.stringify(await get('/api/report?format=json'), null, 2), csv: await get('/api/report?format=csv'), md: await get('/api/report?format=md') };

  // 3. scrub: the demo's temporary directory, ports, and (defensively) any token
  let text = JSON.stringify(fx);
  const tmp = /\/tmp\/toolmarshal-demo-[A-Za-z0-9]+/.exec(transcript)?.[0] || /(?:\/[\w.-]+)*\/toolmarshal-demo-[A-Za-z0-9]+/.exec(text)?.[0];
  if (tmp) text = text.split(tmp).join('/tmp/toolmarshal-demo');
  text = text.split(`127.0.0.1:${PORT}`).join('127.0.0.1:7410');
  if (/tm_[A-Za-z0-9_-]{20,}/.test(text)) throw new Error('a ToolMarshal token appears in the recorded data; refusing to publish it');

  // 4. assemble the site
  rmSync(OUT, { recursive: true, force: true });
  mkdirSync(join(OUT, 'demo', 'engine'), { recursive: true });
  for (const f of readdirSync(join(ROOT, 'ui'))) cpSync(join(ROOT, 'ui', f), join(OUT, 'demo', f));
  writeFileSync(join(OUT, 'demo', 'fixtures.json'), text);
  cpSync(join(ROOT, 'pages', 'static-api.js'), join(OUT, 'demo', 'static-api.js'));
  cpSync(join(ROOT, 'pages', 'static-demo.css'), join(OUT, 'demo', 'static-demo.css'));
  // the policy engine, unchanged apart from its two Node imports
  const policySrc = readFileSync(join(ROOT, 'src', 'policy.js'), 'utf8')
    .replace("import { posix } from 'node:path';", "import { posix } from './node-path.js';")
    .replace("import { digest } from './canonical.js';", "import { digest } from './digest.js';");
  if (!policySrc.includes("./node-path.js") || !policySrc.includes("./digest.js")) throw new Error('policy.js imports changed; update build-pages.mjs');
  writeFileSync(join(OUT, 'demo', 'engine', 'policy.js'), '// Copied from src/policy.js by scripts/build-pages.mjs (only the two imports are rewritten).\n' + policySrc);
  cpSync(join(ROOT, 'src', 'glob.js'), join(OUT, 'demo', 'engine', 'glob.js'));
  cpSync(join(ROOT, 'pages', 'engine'), join(OUT, 'demo', 'engine'), { recursive: true });
  // dashboard page: load the static API before the app, add the banner
  let html = readFileSync(join(ROOT, 'ui', 'index.html'), 'utf8');
  html = html.replace('<link rel="stylesheet" href="styles.css">', '<link rel="stylesheet" href="styles.css">\n  <link rel="stylesheet" href="static-demo.css">')
    .replace('<script type="module" src="app.js"></script>', '<script type="module" src="static-api.js"></script>\n  <script type="module" src="app.js"></script>')
    .replace('<title>', '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; img-src \'self\' data:; object-src \'none\'; base-uri \'none\'">\n  <title>');
  if (!html.includes('static-api.js')) throw new Error('ui/index.html changed; update build-pages.mjs');
  writeFileSync(join(OUT, 'demo', 'index.html'), html);
  // project page
  const clean = transcript.replace(/\x1b\[[0-9;]*m/g, '').split('\nDashboard:')[0]
    .replace(/127\.0\.0\.1:\d+/g, '127.0.0.1:PORT').replace(/\/tmp\/toolmarshal-demo-[A-Za-z0-9]+/g, '/tmp/toolmarshal-demo-XXXX').replace(/apr_[A-Za-z0-9_-]+/g, 'apr_…');
  const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const page = readFileSync(join(ROOT, 'pages', 'index.html'), 'utf8').replace('{{TRANSCRIPT}}', esc(clean.trim())).replace(/{{RECORDED}}/g, fx.recordedAt.slice(0, 10));
  writeFileSync(join(OUT, 'index.html'), page);
  cpSync(join(ROOT, 'pages', 'site.css'), join(OUT, 'site.css'));
  cpSync(join(ROOT, 'ui', 'favicon.svg'), join(OUT, 'favicon.svg'));
  mkdirSync(join(OUT, 'img'));
  for (const f of ['overview', 'approvals', 'changes', 'simulate']) cpSync(join(ROOT, 'docs', 'screenshots', `${f}.png`), join(OUT, 'img', `${f}.png`));
  cpSync(join(ROOT, 'pages', 'media'), join(OUT, 'media'), { recursive: true });
  writeFileSync(join(OUT, '.nojekyll'), '');
  console.error(`site written to ${OUT} (${Object.keys(fx.get).length} recorded responses, ${Object.keys(fx.definitions).length} definitions)`);
} finally {
  proc.kill('SIGTERM');
}
