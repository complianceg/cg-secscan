// Problems the first GitHub trial showed: secrets that Semgrep finds, package versions osv-scanner
// has to guess, and cg-secscan's own test files counted as the repository's.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import * as semgrep from '../src/adapters/semgrep.js';
import { requirementPins, markEstimated } from '../src/adapters/osv-scanner.js';
import { finalize, readCode } from '../src/findings.js';
import { buildBaseline, applyBaseline } from '../src/baseline.js';
import { groupByPackage } from '../src/supplychain.js';
import { resolveTool } from '../src/tools.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.join(HERE, '..', 'bin', 'cg-secscan.js');
const rand = (n) => randomBytes(n * 2).toString('base64').replace(/[^a-zA-Z0-9]/g, '').slice(0, n);

function tmp(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-secscan-trial-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

const result = (checkId, line, cwe, lines = 'requires login') => ({
  check_id: checkId, path: 'server/.env', start: { line }, end: { line },
  extra: { message: 'JWT token detected', severity: 'ERROR', lines, metadata: cwe ? { cwe } : {} },
});

test('semgrep: a secret rule reports a secret, and never carries the line', () => {
  const out = semgrep.parse({ results: [
    result('generic.secrets.security.detected-jwt-token.detected-jwt-token', 3, null, 'TOKEN=eyJhbGciOi...'),
    result('python.flask.security.audit.hardcoded-config', 4, ['CWE-798: Use of Hard-coded Credentials']),
    result('python.lang.security.audit.formatted-sql-query', 5, ['CWE-89: SQL Injection'], 'cur.execute(q)'),
  ] }, '.');
  assert.deepEqual(out.map((f) => f.category), ['secrets', 'secrets', 'sast']);
  assert.equal(out[0].snippet, null, 'the line holding the secret is dropped');
  assert.equal(out[1].cwe, 'CWE-798');
  assert.equal(out[2].snippet, 'cur.execute(q)');
});

test('semgrep secrets: identity follows the line text, not its number', (t) => {
  const dir = tmp(t);
  const token = `eyJ${rand(30)}.${rand(30)}.${rand(20)}`;
  fs.mkdirSync(path.join(dir, 'server'));
  const at = (before, value) => {
    fs.writeFileSync(path.join(dir, 'server', '.env'), `${'# filler\n'.repeat(before)}TOKEN=${value}\n`);
    const [f] = semgrep.parse({ results: [result('generic.secrets.security.detected-jwt-token.detected-jwt-token', before + 1)] }, '.');
    return finalize(f, readCode(dir, f, new Map())).fingerprint;
  };
  const first = at(2, token);
  assert.equal(at(7, token), first, 'moved down the file: same finding');
  assert.notEqual(at(2, `eyJ${rand(30)}.${rand(30)}.${rand(20)}`), first, 'another token: another finding');
});

test('semgrep secrets: an open one in the baseline still fails', () => {
  const f = () => finalize({ tool: 'semgrep', category: 'secrets', ruleId: 'semgrep/generic.secrets.security.detected-jwt-token', severity: 'high', message: 'm', file: 'server/.env', line: 3, extra: {} }, 'TOKEN=x');
  const base = buildBaseline(os.tmpdir(), [f()], { semgrep: '1' }, null);
  const now = [f()];
  applyBaseline(now, base);
  assert.equal(now[0].status, 'new');
});

test('requirements: exact pins, through -r and -c, with pip spelling of names', (t) => {
  const dir = tmp(t);
  fs.writeFileSync(path.join(dir, 'requirements.txt'), [
    '# app', 'Flask==3.1', 'PyJWT[crypto] == 2.10.1 ; python_version > "3.8"', 'requests>=2.31', 'weasyprint', '-r base.txt', '--constraint=pins.txt',
  ].join('\n'));
  fs.writeFileSync(path.join(dir, 'base.txt'), 'python_dotenv===1.1.0\n-r requirements.txt\n');
  fs.writeFileSync(path.join(dir, 'pins.txt'), 'idna==3.9\n');
  const pins = requirementPins(path.join(dir, 'requirements.txt'));
  assert.deepEqual(Object.fromEntries(pins), { flask: '3.1', pyjwt: '2.10.1', 'python-dotenv': '1.1.0', idna: '3.9' });
});

test('requirements: versions osv-scanner picked are marked, still counted', (t) => {
  const dir = tmp(t);
  fs.writeFileSync(path.join(dir, 'requirements.txt'), 'flask==3.1\nweasyprint==63.1\n');
  const row = (pkg, version, eco = 'PyPI', file = 'requirements.txt') => finalize({
    tool: 'osv-scanner', category: 'supply-chain', ruleId: `osv/X-${pkg}`, severity: 'critical', message: `${pkg}@${version}`, file,
    extra: { package: pkg, version, ecosystem: eco },
  });
  const rows = markEstimated([row('Flask', '3.1.0'), row('pillow', '9.5.0'), row('weasyprint', '68.0'), row('vite', '6.4.1', 'npm', 'package-lock.json')], dir);
  assert.deepEqual(rows.map((f) => !!f.extra.versionEstimated), [false, true, true, false]);
  assert.match(rows[1].message, /version estimated/);
  assert.ok(rows.every((f) => f.status === 'new' && f.severity === 'critical'));
  const grouped = groupByPackage(rows);
  assert.equal(grouped.find((p) => p.package === 'pillow').estimated, true);
  assert.equal(grouped.find((p) => p.package === 'Flask').estimated, false);
});

test('cli: cg-secscan\'s own files are not counted as the repo\'s excluded paths', { skip: !resolveTool('gitleaks').path && 'gitleaks not installed' }, (t) => {
  const dir = tmp(t);
  fs.mkdirSync(path.join(dir, '.cg-secscan-tool'));
  fs.writeFileSync(path.join(dir, '.cg-secscan-tool', 'case.js'), `const t = 'ghp_${rand(36)}';\n`);
  fs.writeFileSync(path.join(dir, 'app.js'), 'console.log(1);\n');
  const r = spawnSync(process.execPath, [BIN, 'scan', dir, '--only', 'gitleaks', '--no-baseline', '--format', 'json', '--quiet'], { encoding: 'utf8' });
  const j = JSON.parse(r.stdout);
  assert.equal(j.counts.ownFiles, 1);
  assert.equal(j.counts.excluded, 0);
  assert.equal(j.findings.length, 0);
  const md = spawnSync(process.execPath, [BIN, 'scan', dir, '--only', 'gitleaks', '--no-baseline', '--format', 'md', '--quiet'], { encoding: 'utf8' });
  assert.match(md.stdout, /0 in excluded paths · 1 in cg-secscan's own test files/);
});
