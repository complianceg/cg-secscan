/**
 * Known problems, and harmless lookalikes, that every version of cg-secscan is measured against.
 * They are written to a temp folder and scanned there; they never appear in another repo's results.
 *
 * Each case says what must happen:
 *   found   a real problem that must be reported as a new finding
 *   missed  a real problem this scanner does not catch: an admitted gap
 *   clean   harmless code that must not be reported
 *   noisy   harmless code that is reported anyway: an admitted false alarm
 *
 * A gap that starts being caught fails too, so the list stays true: change it to `found`.
 * Never turn a `found` into `missed` to make a change pass. When a real problem slips through in
 * a product, add it here first.
 *
 * `by` is the scanner being measured: the case runs only when it is installed, and only its
 * findings count. `rule` (optional) is a pattern the rule id must match. Code flaws are planted
 * once per code scanner, so a gap in one can be covered by the other.
 */
import { createHash } from 'node:crypto';

// Values look random but are the same on every run: gitleaks has a randomness threshold, so truly
// random values would pass or fail by luck. They are derived, not written out, so this file holds no keys.
let n = 0;
const bytes = (len) => Buffer.concat(Array.from({ length: Math.ceil(len / 32) }, () => createHash('sha256').update(`planted-${n++}`).digest())).subarray(0, len);
const hex = (len) => bytes(len).toString('hex');
const alnum = (len) => bytes(len * 3).toString('base64').replace(/[^a-zA-Z0-9]/g, '').slice(0, len);
const entropy = (s) => -Object.values([...s].reduce((m, c) => ({ ...m, [c]: (m[c] || 0) + 1 }), {})).reduce((a, k) => a + (k / s.length) * Math.log2(k / s.length), 0);
const uuidWhere = (ok) => { for (;;) { const h = hex(16); const u = `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20)}`; if (ok(entropy(u))) return u; } };
const uuid = () => uuidWhere((e) => e > 3.6);
const dullUuid = () => uuidWhere((e) => e < 3.45); // about 1 real UUID in 20

const secret = (id, file, text, over = {}) => ({ id, group: 'secrets', by: 'gitleaks', expect: 'found', file, text, ...over });
const code = (id, by, file, text, over = {}) => ({ id, group: 'code', by, expect: 'found', file, text, ...over });
const pkg = (id, file, text, name, over = {}) => ({ id, group: 'packages', by: 'osv-scanner', expect: 'found', file, text, package: name, ...over });

const express = (route) => `import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { exec, execFile } from 'node:child_process';
import mysql from 'mysql';
const app = express();
const db = mysql.createConnection({ host: 'localhost' });
${route}
app.listen(3000);
`;
const flask = (body) => `import os
import sqlite3
import subprocess
import yaml
from flask import Flask, request
app = Flask(__name__)

@app.route("/x")
def x():
${body.split('\n').map((l) => `    ${l}`).join('\n')}
`;

const CODE = {
  'js-command-injection': ['js', express("app.get('/a', (req, res) => { exec('ping -c 1 ' + req.query.host, (e, out) => res.send(out)); });")],
  // the public Semgrep rule misses the node: prefix in this form everywhere, and in the form above on Linux
  'js-command-injection-require': ['js', "const { exec } = require('node:child_process');\nconst app = require('express')();\napp.get('/a', (req, res) => { exec('ping -c 1 ' + req.query.host, (e, out) => res.send(out)); });"],
  'js-sql-injection': ['js', express("app.get('/a', (req, res) => { db.query(\"SELECT * FROM users WHERE id = '\" + req.query.id + \"'\", (e, rows) => res.json(rows)); });")],
  'js-ssrf': ['js', express("app.get('/a', async (req, res) => { const r = await fetch(req.query.url); res.send(await r.text()); });")],
  'js-path-traversal': ['js', express("app.get('/a/:name', (req, res) => { const p = path.join('/srv/uploads', req.params.name); res.send(fs.readFileSync(p)); });")],
  'js-eval': ['js', express("app.get('/a', (req, res) => { res.send(String(eval(req.query.expr))); });")],
  'js-xss': ['js', express("app.get('/a', (req, res) => { res.send('<h1>Hello ' + req.query.name + '</h1>'); });")],
  'py-command-injection': ['py', flask('return subprocess.check_output("ping -c 1 " + request.args["host"], shell=True)')],
  'py-sql-injection': ['py', flask('conn = sqlite3.connect("app.db")\nreturn str(conn.execute("SELECT * FROM users WHERE id = \'%s\'" % request.args["id"]).fetchall())')],
  'py-unsafe-yaml': ['py', flask('return str(yaml.load(request.data, Loader=yaml.Loader))')],
  'py-eval': ['py', flask('return str(eval(request.args["expr"]))')],
};
const SAFE_CODE = {
  'js-parameterised-sql': ['js', express("app.get('/a', (req, res) => { db.query('SELECT * FROM users WHERE id = ?', [req.query.id], (e, rows) => res.json(rows)); });")],
  'js-fixed-command': ['js', express("app.get('/a', (req, res) => { execFile('uptime', [], (e, out) => res.json({ out })); });")],
  'py-parameterised-sql': ['py', flask('conn = sqlite3.connect("app.db")\nreturn {"rows": conn.execute("SELECT * FROM users WHERE id = ?", (request.args["id"],)).fetchall()}')],
  'py-safe-yaml': ['py', flask('return {"v": yaml.safe_load(request.data)}')],
};

// measured with Sighthound 1.0; Semgrep handles all four correctly
const SIGHTHOUND_MISSES = ['js-sql-injection', 'js-path-traversal', 'js-xss'];
const SIGHTHOUND_NOISE = ['py-parameterised-sql'];

export const CASES = [
  // --- secrets: one per file
  secret('github-token', 'src/a1.ts', `export const t = 'ghp_${alnum(36)}';`, { rule: /github-pat$/ }),
  // cg-secscan-ignore: slack-bot-token template only, the value is derived at runtime
  secret('slack-token', 'src/a2.ts', `export const t = 'xoxb-123456789012-1234567890123-${alnum(24)}';`, { rule: /slack/ }),
  secret('api-key-hex', 'src/a3.ts', `export const svc = { apiKey: '${hex(20)}' };`),
  secret('api-key-uuid', 'src/a4.ts', `export const svc = { apiKey: '${uuid()}' };`),
  secret('client-secret', 'src/a5.ts', `const clientSecret = '${hex(20)}';`),
  secret('auth-token-uuid', 'src/a6.ts', `const authToken = '${uuid()}';`),
  secret('npmrc-token', 'a7/.npmrc', `//npm.example.com/:_authToken=${uuid()}`),
  secret('env-file', 'a8/.env', `SESSION_SECRET=${hex(32)}`),
  secret('storage-account-key', 'a9/Dockerfile', `FROM scratch\nENV CONN=DefaultEndpointsProtocol=https;AccountName=demo;AccountKey=${bytes(64).toString('base64')};EndpointSuffix=core.windows.net`),
  // cg-secscan-ignore: private-key template only, the body is derived at runtime
  secret('private-key', 'src/a10.ts', `export const K = \`-----BEGIN PRIVATE KEY-----\n${Array.from({ length: 20 }, () => alnum(64)).join('\n')}\n-----END PRIVATE KEY-----\`;`, { rule: /private-key$/ }),
  // the case the withdrawn "hide UUIDs in key fields" rule got wrong
  secret('client-key-looks-like-record-id', 'src/a11.ts', `export const maps = new MapsClient({ key: '${uuid()}' });`),
  secret('key-near-credential-words', 'src/a12.ts', `const auth = { header: 'x-api-key', key: '${uuid()}' };`),
  secret('deleted-but-in-history', 'src/a13.ts', `export const svc = { apiKey: '${hex(20)}' };`, { history: true }),
  secret('key-in-request-params', 'src/a14.ts', `await axios.get(url, { params: { key: '${uuid()}' } });`),
  // gitleaks ignores generic values below entropy 3.5
  secret('api-key-uuid-low-entropy', 'src/a15.ts', `export const svc = { apiKey: '${dullUuid()}' };`, { expect: 'missed' }),
  secret('record-id', 'src/b1.ts', `export const ROLE = { key: '${uuid()}', name: 'Platform Administrator' };`, { expect: 'noisy' }),
  secret('uuid-in-id-field', 'src/b2.ts', `export const ROLE = { id: '${uuid()}', name: 'Platform Administrator' };`, { expect: 'clean' }),
  secret('env-reference', 'src/b3.ts', 'export const svc = { apiKey: process.env.SERVICE_API_KEY };', { expect: 'clean' }),
  secret('placeholder', 'src/b4.ts', "export const svc = { apiKey: 'your-api-key-here' };", { expect: 'clean' }),

  // --- vulnerable packages
  pkg('npm-vulnerable', 'p1/package-lock.json', JSON.stringify({ name: 'p1', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 'p1', version: '1.0.0', dependencies: { minimist: '1.2.0' } }, 'node_modules/minimist': { version: '1.2.0', resolved: 'https://registry.npmjs.org/minimist/-/minimist-1.2.0.tgz' } } }, null, 2), 'minimist'),
  pkg('yarn-vulnerable', 'p2/yarn.lock', '# yarn lockfile v1\n\n\nvm2@3.9.19:\n  version "3.9.19"\n  resolved "https://registry.yarnpkg.com/vm2/-/vm2-3.9.19.tgz"\n', 'vm2'),
  pkg('python-vulnerable', 'p3/requirements.txt', 'pyyaml==5.3.1\n', 'pyyaml'),
  pkg('npm-harmless', 'p4/package-lock.json', JSON.stringify({ name: 'p4', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 'p4', version: '1.0.0', dependencies: { 'is-number': '7.0.0' } }, 'node_modules/is-number': { version: '7.0.0', resolved: 'https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz' } } }, null, 2), 'is-number', { expect: 'clean' }),

  // --- code flaws: measured per scanner, so it is clear what each one contributes
  ...Object.entries(CODE).flatMap(([id, [ext, text]]) => ['semgrep', 'sighthound'].map((by) => code(id, by, `code/${id}.${ext}`, text, { expect: SIGHTHOUND_MISSES.includes(id) && by === 'sighthound' ? 'missed' : 'found' }))),
  ...Object.entries(SAFE_CODE).flatMap(([id, [ext, text]]) => ['semgrep', 'sighthound'].map((by) => code(id, by, `safe/${id}.${ext}`, text, { expect: SIGHTHOUND_NOISE.includes(id) && by === 'sighthound' ? 'noisy' : 'clean' }))),
];
