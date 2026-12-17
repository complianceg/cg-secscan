import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { runScan } from '../src/scan.js';
import { ADAPTERS } from '../src/adapters/index.js';
import { finalize } from '../src/findings.js';
import { applyBaseline, buildBaseline, loadBaseline, saveBaseline, setEntries, standing } from '../src/baseline.js';
import { dedupeSupplyChain } from '../src/supplychain.js';
import { gitIgnored } from '../src/util.js';
import { toMarkdown, toText } from '../src/report.js';

const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'cg-secscan.js');
const git = (dir, ...a) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'core.hooksPath=/dev/null', '-c', 'commit.gpgsign=false', ...a], { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
const sast = (file, over = {}) => ({ tool: 'fake', category: 'sast', ruleId: 'fake/rule', severity: 'high', message: 'm', file, line: 1, snippet: file, ...over });
const secret = (file, over = {}) => ({ tool: 'fake', category: 'secrets', ruleId: 'fake/key', severity: 'high', message: 'm', file, line: 1, extra: { secretHash: file }, ...over });
const OK = { reason: 'checked', approvedBy: 'sam' };

function folder(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-secscan-bl-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const f of ['a.js', 'b.js', 'c.js']) fs.writeFileSync(path.join(dir, f), `${f}\n`);
  return dir;
}

async function scan(dir, findings, opts = {}, result = {}) {
  const real = ADAPTERS.splice(0);
  ADAPTERS.push({ name: 'fake', category: 'sast', mandatory: true, applies: () => true, available: () => ({ ok: true, bin: 'f' }), version: () => '1', scan: () => ({ findings: structuredClone(findings), ...result }) });
  try { return await runScan(dir, { mode: 'ci', ...opts }); } finally { ADAPTERS.splice(0, Infinity, ...real); }
}
async function record(dir, findings, result) {
  const r = await scan(dir, findings, { useBaseline: false }, result);
  saveBaseline(dir, buildBaseline(dir, r.findings, r.toolVersions, loadBaseline(dir), { dueDays: r.config.dueDays, unchecked: r.unchecked }));
  return loadBaseline(dir);
}

test('known findings pass, but every report keeps counting them as open', async (t) => {
  const dir = folder(t);
  await record(dir, [sast('a.js'), sast('b.js')]);
  const r = await scan(dir, [sast('a.js'), sast('b.js')]);
  assert.equal(r.ok, true);
  for (const out of [toText(r), toMarkdown(r)]) assert.match(out, /0 to review · 2 known and still open/);
});

test('a scan of a few files still counts the known problems everywhere else', async (t) => {
  const dir = folder(t);
  git(dir, 'init', '-q', '-b', 'main');
  await record(dir, [sast('a.js'), sast('b.js')]);
  git(dir, 'add', '-A'); git(dir, 'commit', '-qm', 'one');
  fs.writeFileSync(path.join(dir, 'c.js'), 'changed\n');
  const r = await scan(dir, [], { scope: 'changed', base: 'main' });
  assert.equal(r.backlog.open, 2);
  assert.deepEqual(r.resolved, []);
});

test('an open secret in the baseline goes on failing until it is rotated or ruled out', async (t) => {
  const dir = folder(t);
  const b = await record(dir, [secret('a.js')]);
  const before = await scan(dir, [secret('a.js')]);
  assert.equal(before.ok, false);
  assert.match(toMarkdown(before), /a secret counts until it is marked rotated or false-positive/);
  const [fp] = Object.keys(b.findings);
  assert.throws(() => setEntries(b, [fp], { status: 'accepted', due: '2999-01-01', ...OK }), /cannot be accepted/);
  setEntries(b, [fp], { status: 'rotated', ...OK }); saveBaseline(dir, b);
  const after = await scan(dir, [secret('a.js')]);
  assert.equal(after.ok, true);
  assert.match(toText(after), /1 rotated secrets/);
});

test('a possible record ID can be known without being settled, and stays counted as open', async (t) => {
  const dir = folder(t);
  const id = secret('a.js', { extra: { secretHash: 'x', possibleRecordId: true } });
  await record(dir, [id]);
  const r = await scan(dir, [id]);
  assert.equal(r.ok, true);
  assert.equal(r.backlog.open, 1);
});

test('due dates follow severity; overdue and expired entries are open again', () => {
  const addedAt = '2026-01-01T00:00:00Z';
  const at = (e, today) => standing({ severity: 'critical', category: 'sast', addedAt, ...e }, { today });
  assert.deepEqual([at({}, '2026-01-08').due, at({}, '2026-01-08').overdue, at({}, '2026-01-09').overdue], ['2026-01-08', false, true]);
  assert.equal(at({ severity: 'low' }, '2030-01-01').overdue, false);
  const accepted = { status: 'accepted', due: '2026-06-01', ...OK };
  assert.equal(at(accepted, '2026-06-01').status, 'accepted');
  assert.deepEqual([at(accepted, '2026-06-02').status, at(accepted, '2026-06-02').overdue], ['open', true]);
});

test('a hand-edited status that does not hold up counts as open', () => {
  const base = { severity: 'high', category: 'sast', addedAt: '2026-01-01T00:00:00Z' };
  for (const bad of [{ status: 'false-positive' }, { status: 'wontfix', ...OK }, { status: 'rotated', ...OK }, { status: 'accepted', ...OK }, { status: 'false-positive', reason: 'x' }]) {
    assert.equal(standing({ ...base, ...bad }).status, 'open', JSON.stringify(bad));
    assert.ok(standing({ ...base, ...bad }).problem);
  }
});

test('updating keeps owners and statuses, and entries a failed scanner could not check', async (t) => {
  const dir = folder(t);
  const b = await record(dir, [sast('a.js'), sast('b.js')]);
  const fp = Object.keys(b.findings).find((k) => b.findings[k].file === 'a.js');
  setEntries(b, [fp], { status: 'accepted', owner: 'team-x', due: '2999-01-01', ...OK }); saveBaseline(dir, b);
  const same = await record(dir, [sast('a.js')], { error: 'crashed' });
  assert.deepEqual(Object.values(same.findings).map((e) => [e.file, e.status, e.owner || null]).sort(), [['a.js', 'accepted', 'team-x'], ['b.js', 'open', null]]);
  assert.equal(Object.keys((await record(dir, [sast('a.js')])).findings).length, 1, 'a clean scan drops what is fixed');
});

test('only a scan that could see a finding can call it resolved', async (t) => {
  const dir = folder(t);
  git(dir, 'init', '-q', '-b', 'main'); git(dir, 'add', '-A'); git(dir, 'commit', '-qm', 'one');
  await record(dir, [sast('a.js'), sast('b.js'), secret('c.js')], { allHistory: true });
  const gone = async (result) => (await scan(dir, [], {}, result)).resolved.map((x) => x.file).sort();
  assert.deepEqual(await gone({ allHistory: true }), ['a.js', 'b.js', 'c.js']);
  assert.deepEqual(await gone({}), ['a.js', 'b.js'], 'a secret may still be in history');
  assert.deepEqual(await gone({ allHistory: true, partial: ['a.js'] }), ['b.js', 'c.js'], 'half-read file');
  assert.deepEqual(await gone({ error: 'x' }), []);
  fs.writeFileSync(path.join(dir, '.cg-secscan.json'), JSON.stringify({ exclude: ['b.js'] }));
  assert.deepEqual(await gone({ allHistory: true }), ['a.js', 'c.js'], 'excluded is not fixed');
  assert.equal((await scan(dir, [], {}, { allHistory: true })).backlog.open, 1);
});

test('a branch that changes the baseline or the config says so', async (t) => {
  const dir = folder(t);
  git(dir, 'init', '-q', '-b', 'main'); git(dir, 'add', '-A'); git(dir, 'commit', '-qm', 'one');
  git(dir, 'checkout', '-qb', 'feature');
  fs.writeFileSync(path.join(dir, 'a.js'), 'x\n');
  assert.equal((await scan(dir, [], { scope: 'changed', base: 'main' })).gateChanges, null);
  await record(dir, [sast('a.js')]);
  fs.writeFileSync(path.join(dir, '.cg-secscan.json'), '{"failOn":{"ci":"none"}}');
  const r = await scan(dir, [sast('a.js')], { scope: 'changed', base: 'main' });
  for (const out of [toText(r), toMarkdown(r)]) assert.match(out, /changes what the scan lets through: adds 1 baseline entries, changes \.cg-secscan\.json/);
});

test('a known advisory stays known whether or not the additional scanners ran', () => {
  const row = (tool, rule, extra) => ({ tool, category: 'supply-chain', ruleId: `${tool}/${rule}`, severity: 'high', message: 'm', file: 'requirements.txt', line: null, extra: { package: 'p', version: '1.0', aliases: [], ...extra } });
  const osv = () => row('osv-scanner', 'GHSA-aaaa-bbbb-cccc', { fixedIn: null });
  const pip = () => row('pip-audit', 'GHSA-aaaa-bbbb-cccc', { fixedIn: '2.0' });
  const [alone] = dedupeSupplyChain([finalize(osv())], os.tmpdir());
  const both = dedupeSupplyChain([finalize(pip()), finalize(osv())], os.tmpdir());
  assert.equal(both.length, 1);
  assert.equal(both[0].fingerprint, alone.fingerprint);
  assert.equal(both[0].extra.fixedIn, '2.0');
});

test('a committed file that .gitignore also lists is not treated as local', (t) => {
  const dir = folder(t);
  git(dir, 'init', '-q');
  fs.writeFileSync(path.join(dir, '.env'), 'x\n'); fs.writeFileSync(path.join(dir, '.gitignore'), '.env\nlocal.env\n'); fs.writeFileSync(path.join(dir, 'local.env'), 'x\n');
  git(dir, 'add', '-f', '.env', '.gitignore'); git(dir, 'commit', '-qm', 'one');
  assert.deepEqual([...gitIgnored(dir, ['.env', 'local.env', 'a.js'])], ['local.env']);
});

test('cli: baseline set needs a filter and approval, and list shows the result', async (t) => {
  const dir = folder(t);
  await record(dir, [sast('a.js'), sast('b.js')]);
  const cli = (...a) => spawnSync(process.execPath, [BIN, 'baseline', ...a, dir], { encoding: 'utf8' });
  assert.match(cli('set', '--owner', 'x').stderr, /say which findings/);
  assert.match(cli('set', '--path', 'a.js', '--status', 'false-positive').stderr, /needs a reason and approved-by/);
  assert.equal(cli('set', '--path', 'a.js', '--status', 'false-positive', '--reason', 'constant input', '--approved-by', 'sam').status, 0);
  assert.equal(cli('set', '--path', '*.js', '--owner', 'team-x', '--due', '2999-01-01').status, 0);
  assert.match(cli('list', '--with-status', 'open').stdout, /open\s+2999-01-01\s+team-x\s+fake\/rule\s+b\.js:1\n1 finding/);
  assert.match(cli('list', '--unowned').stdout, /^0 finding/);
  assert.match(cli('set', '--id', 'zzz', '--owner', 'x').stderr, /no known finding with id zzz/);
});
