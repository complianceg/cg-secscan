// The whole flow on a small throwaway app: node scripts/demo.mjs <step>   (run the steps in order)
// Every step runs the real commands and prints them. Needs the scanners, and the dashboard for uploads.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dojoSettings } from '../src/defectdojo.js';

const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'cg-secscan.js');
const HOME = path.join(os.homedir(), '.cg-secscan', 'demo');
const APP = path.join(HOME, 'demo-app');
const OUT = path.join(HOME, 'reports');

const git = (...a) => execFileSync('git', ['-c', 'user.name=demo', '-c', 'user.email=demo@example.invalid', '-c', 'core.autocrlf=false', '-c', 'core.hooksPath=/dev/null', '-c', 'commit.gpgsign=false', ...a], { cwd: APP, stdio: ['ignore', 'pipe', 'ignore'] });
const write = (f, text) => fs.writeFileSync(path.join(APP, f), text);
const commit = (msg) => { git('add', '-A'); git('commit', '-qm', msg); };
const say = (text) => console.log(`\n${text}`);

/** Run the real CLI, and stop the demo if it did not end the way this step is meant to show. */
function cg(expected, ...args) {
  console.log(`\n$ cg-secscan ${args.map((a) => (/\s/.test(a) ? `"${a}"` : a.replace(HOME, '…'))).join(' ')}\n`);
  const { status } = spawnSync(process.execPath, [BIN, ...args, '--quiet'], { cwd: APP, stdio: 'inherit' });
  console.log(`\n(exit code ${status})`);
  if (status !== expected) throw new Error(`expected exit code ${expected}, got ${status}`);
}
const full = (name, expected) => cg(expected, 'scan', '--ci', '--format', 'text', '--out', path.join(OUT, name));
const upload = (name) => cg(0, 'upload', '--product', 'demo-app', '--report', path.join(OUT, name));

/** Remove the last demo from the dashboard, so step 1 starts clean. Only ever on this machine. */
async function resetDashboard() {
  const { url, token } = dojoSettings();
  if (!/^http:\/\/(localhost|127\.0\.0\.1)[:/]/.test(`${url}/`)) throw new Error(`the demo only uses a dashboard on this machine, not ${url}`);
  const call = async (method, at) => {
    const r = await fetch(`${url}/api/v2/${at}`, { method, headers: { authorization: `Token ${token}` } }).catch(() => null);
    if (!r?.ok) throw new Error(`the dashboard does not answer at ${url}: node scripts/dashboard.mjs up`);
    return method === 'GET' ? r.json() : null;
  };
  for (const p of (await call('GET', 'products/?name_exact=demo-app')).results) if (p.name === 'demo-app') await call('DELETE', `products/${p.id}/`);
}

const app = (routes) => `import { exec } from 'node:child_process';
import express from 'express';
import mysql from 'mysql';

const app = express();
const db = mysql.createConnection({ host: 'localhost', user: 'app', password: process.env.DB_PASSWORD });

app.get('/health', (req, res) => res.json({ ok: true }));
${routes.join('')}
app.listen(3000);
`;
const OLD = `
app.get('/user', (req, res) => {
  db.query("SELECT * FROM users WHERE id = '" + req.query.id + "'", (err, rows) => res.json(rows));
});
`;
const BAD = `
app.get('/ping', (req, res) => {
  exec('ping -c 1 ' + req.query.host, (err, out) => res.send(out));
});
`;
const GOOD = `
app.get('/version', (req, res) => {
  exec('node --version', (err, out) => res.send(out));
});
`;
const LOCK = (v) => JSON.stringify({ name: 'demo-app', version: '1.0.0', lockfileVersion: 3, requires: true, packages: {
  '': { name: 'demo-app', version: '1.0.0', dependencies: { minimist: v } },
  'node_modules/minimist': { version: v, resolved: `https://registry.npmjs.org/minimist/-/minimist-${v}.tgz` },
} }, null, 2) + '\n';

const steps = {
  1: ['First scan: record what is already there, and send it to the dashboard', async () => {
    await resetDashboard();
    fs.rmSync(HOME, { recursive: true, force: true });
    fs.mkdirSync(APP, { recursive: true });
    git('init', '-q', '-b', 'main');
    write('package.json', JSON.stringify({ name: 'demo-app', version: '1.0.0', type: 'module', dependencies: { minimist: '1.2.5' } }, null, 2) + '\n');
    write('package-lock.json', LOCK('1.2.5'));
    write('server.js', app([OLD]));
    commit('the app as it is today');
    say('The app already has an SQL injection and an outdated package.');
    cg(0, 'scan', '--format', 'text', '--out', path.join(OUT, 'baseline'), '--update-baseline');
    cg(0, 'baseline', 'set', '--path', '*', '--owner', 'web-team');
    commit('security baseline');
    upload('baseline');
  }],
  2: ['A pull request that adds a problem and a secret is stopped', () => {
    git('checkout', '-qB', 'feature-ping', 'main');
    write('server.js', app([OLD, BAD]));
    write('client.js', `export const token = 'ghp_${randomBytes(60).toString('base64').replace(/[^a-zA-Z0-9]/g, '').slice(0, 36)}';\n`);
    commit('add ping');
    cg(1, 'scan', '--ci', '--format', 'text', '--scope', 'changed', '--base', 'main', '--out', path.join(OUT, 'pr-bad'));
  }],
  3: ['A clean pull request passes, and the report still counts the old problems', () => {
    git('checkout', '-qB', 'feature-version', 'main');
    write('server.js', app([OLD, GOOD]));
    commit('add version');
    cg(0, 'scan', '--ci', '--format', 'text', '--scope', 'changed', '--base', 'main', '--out', path.join(OUT, 'pr-good'));
    say('A pull request scan cannot be uploaded: everything it did not look at would seem fixed.');
    cg(2, 'upload', '--product', 'demo-app', '--report', path.join(OUT, 'pr-good'));
  }],
  4: ['A problem gets onto main anyway: the full scan finds it and the dashboard shows it', () => {
    git('checkout', '-q', 'main');
    write('server.js', app([OLD, BAD]));
    commit('ping, merged without a check');
    full('night-1', 1);
    upload('night-1');
    cg(1, 'release-check', '--report', path.join(OUT, 'night-1'));
  }],
  5: ['It is fixed and the secret is rotated: the dashboard closes both', () => {
    write('server.js', app([OLD, GOOD]));
    commit('fix ping');
    say('The secret from the rejected pull request is still in git history, so deleting it was not enough.');
    cg(1, 'scan', '--ci', '--format', 'text', '--out', path.join(OUT, 'night-2'), '--update-baseline');
    say('Someone has the token revoked, and records that:');
    cg(0, 'baseline', 'set', '--tool', 'gitleaks', '--status', 'rotated', '--reason', 'token revoked on GitHub', '--approved-by', 'sam', '--owner', 'web-team');
    commit('record the rotated token');
    upload('night-2');
    cg(0, 'release-check', '--report', path.join(OUT, 'night-2'));
  }],
  6: ['Known problems that are past their due date stop a release', () => {
    cg(0, 'baseline', 'set', '--tool', 'osv-scanner', '--due', '2026-01-31');
    cg(1, 'release-check', '--report', path.join(OUT, 'night-2'));
    say('The package is upgraded:');
    write('package.json', JSON.stringify({ name: 'demo-app', version: '1.0.0', type: 'module', dependencies: { minimist: '1.2.8' } }, null, 2) + '\n');
    write('package-lock.json', LOCK('1.2.8'));
    commit('upgrade minimist');
    full('night-3', 0);
    upload('night-3');
    cg(0, 'release-check', '--report', path.join(OUT, 'night-3'));
  }],
};

const which = process.argv[2];
if (which !== 'all' && !steps[which]) {
  console.log('usage: node scripts/demo.mjs <step>|all\n');
  for (const [n, [title]] of Object.entries(steps)) console.log(`  ${n}  ${title}`);
  console.log(`\nStep 1 starts over with a fresh app in ${APP}`);
  process.exit(which ? 2 : 0);
}
try {
  for (const n of which === 'all' ? Object.keys(steps) : [which]) {
    if (n !== '1' && !fs.existsSync(APP)) throw new Error('run step 1 first');
    console.log(`\n${'='.repeat(78)}\n${n}. ${steps[n][0]}\n${'='.repeat(78)}`);
    await steps[n][1]();
  }
} catch (e) { console.error(`\ndemo: ${e.message}`); process.exit(1); }
