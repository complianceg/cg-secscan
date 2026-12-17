import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { runScan } from '../src/scan.js';
import { ADAPTERS } from '../src/adapters/index.js';
import { toMarkdown, toSuppressedList, toText } from '../src/report.js';

const finding = (over = {}) => ({ tool: 'fake', category: 'sast', ruleId: 'fake/rule', severity: 'high', message: 'm', file: 'a.js', line: 1, snippet: 'x', ...over });

/** Run a CI scan against a stand-in scanner, so these tests do not depend on what is installed. */
async function scanWith(over, { config = {}, opts = {} } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-secscan-inc-'));
  fs.writeFileSync(path.join(dir, 'a.js'), 'x\n');
  fs.writeFileSync(path.join(dir, '.cg-secscan.json'), JSON.stringify(config));
  const real = ADAPTERS.splice(0); // no mandatory scanner to miss: only the stand-in exists
  ADAPTERS.push({ name: 'fake', category: 'sast', mandatory: true, applies: () => true, available: () => ({ ok: true, bin: 'fake' }), version: () => '1.0', scan: () => ({ findings: [] }), ...over });
  try { return await runScan(dir, { mode: 'ci', ...opts }); }
  finally { ADAPTERS.splice(0, Infinity, ...real); fs.rmSync(dir, { recursive: true, force: true }); }
}

test('a complete scan with nothing new passes', async () => {
  const r = await scanWith({});
  assert.equal(r.ok, true);
  assert.match(toText(r), /PASS/);
});

test('a missing scanner is INCOMPLETE and fails CI', async () => {
  const r = await scanWith({ available: () => ({ ok: false, reason: 'not installed' }) });
  assert.equal(r.ok, false);
  for (const out of [toText(r), toMarkdown(r)]) { assert.match(out, /INCOMPLETE/); assert.doesNotMatch(out, /PASS/); }
});

test('a scanner that fails part-way is INCOMPLETE even if it found something', async () => {
  const r = await scanWith({ scan: () => ({ findings: [finding({ severity: 'low' })], error: 'stopped half-way' }) });
  assert.equal(r.ok, false);
  assert.match(toMarkdown(r), /INCOMPLETE[\s\S]*stopped half-way/);
});

test('a repo cannot switch a mandatory scanner off or ignore that it is missing', async () => {
  const r = await scanWith({ available: () => ({ ok: false, reason: 'not installed' }) }, { config: { failOnToolError: false, adapters: { fake: false } } });
  assert.equal(r.ok, false);
  assert.match(toText(r), /INCOMPLETE/);
  assert.match(toText(r), /adapters\.fake: false is ignored/);
  assert.match(toText(r), /failOnToolError: false is ignored/);
  assert.doesNotMatch(toText(r), /PASS/);
});

test('leaving a mandatory scanner out is INCOMPLETE; a misspelt name is an error', async () => {
  const r = await scanWith({}, { opts: { skip: ['fake'] } });
  assert.equal(r.ok, false);
  assert.deepEqual(r.incomplete[0], { tool: 'fake', why: 'left out with --skip' });
  await assert.rejects(scanWith({}, { opts: { only: ['gitleeks'] } }), /unknown scanner: gitleeks/);
});

test('an additional scanner never decides the result, but its findings and failures are shown', async () => {
  const failing = { mandatory: false, scan: () => ({ findings: [finding({ severity: 'critical' })], error: 'crashed' }) };
  const r = await scanWith(failing);
  assert.equal(r.ok, true);
  assert.equal(r.counts.new, 1);
  assert.match(toText(r), /PASS \(nothing new at high or above from the mandatory scanners; 1 from the additional ones to review/);
  for (const out of [toText(r), toMarkdown(r)]) { assert.match(out, /crashed/); assert.doesNotMatch(out, /INCOMPLETE/); }
  assert.equal((await scanWith({ mandatory: false }, { config: { adapters: { fake: false } } })).toolRuns[0].reason, 'disabled in config');
});

test('the mandatory three are mandatory', () => {
  assert.deepEqual(ADAPTERS.filter((a) => a.mandatory).map((a) => a.name).sort(), ['gitleaks', 'osv-scanner', 'semgrep']);
});

test('a scanner past the time limit is stopped, helpers included, and the scan is INCOMPLETE', async () => {
  const beat = path.join(os.tmpdir(), `cg-secscan-beat-${process.pid}`);
  const helper = `setInterval(() => require('fs').writeFileSync(${JSON.stringify(beat)}, String(Date.now())), 50)`;
  const parent = `require('child_process').spawn(process.execPath, ['-e', ${JSON.stringify(helper)}]); setInterval(() => {}, 1000)`;
  const started = Date.now();
  const r = await scanWith({ scan: async ({ exec }) => ({ findings: [], error: (await exec(process.execPath, ['-e', parent])).error?.message }) }, { opts: { timeLimit: 0.05 } });
  assert.ok(Date.now() - started < 20000);
  assert.equal(r.ok, false);
  assert.match(r.incomplete[0].why, /stopped at the 0\.05-minute time limit/);
  await new Promise((res) => setTimeout(res, 500));
  const last = fs.readFileSync(beat, 'utf8');
  await new Promise((res) => setTimeout(res, 500));
  assert.equal(fs.readFileSync(beat, 'utf8'), last, 'the helper process is gone too');
  fs.rmSync(beat);
  await assert.rejects(scanWith({}, { opts: { timeLimit: 0 } }), /time limit/);
});

test('a scan that ends early still clears its temp folders, which can hold secrets', () => {
  const mod = new URL('../src/exec.js', import.meta.url).href;
  const code = `import { tempDir } from ${JSON.stringify(mod)}; import fs from 'node:fs'; const { dir } = tempDir('cg-secscan-early-'); fs.writeFileSync(dir + '/report.json', 'secret'); console.log(dir); process.exit(3);`;
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', code], { encoding: 'utf8' });
  assert.equal(r.status, 3);
  assert.equal(fs.existsSync(r.stdout.trim()), false);
});

test('mandatory scanners run side by side, and finish before the additional ones start', async () => {
  const log = [];
  const tool = (name, mandatory) => ({ name, category: 'sast', mandatory, applies: () => true, available: () => ({ ok: true, bin: name }), version: () => '1',
    scan: async () => { log.push(`${name} start`); await new Promise((res) => setTimeout(res, 50)); log.push(`${name} end`); return { findings: [] }; } });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-secscan-par-'));
  const real = ADAPTERS.splice(0);
  ADAPTERS.push(tool('extra', false), tool('a', true), tool('b', true));
  try { await runScan(dir, { mode: 'ci' }); } finally { ADAPTERS.splice(0, Infinity, ...real); fs.rmSync(dir, { recursive: true, force: true }); }
  assert.deepEqual(log.slice(0, 2), ['a start', 'b start']);
  assert.deepEqual(log.slice(-2), ['extra start', 'extra end']);
});

test('findings of a scanner that did not run are not called resolved', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-secscan-res-'));
  fs.mkdirSync(path.join(dir, '.cg-secscan'));
  fs.writeFileSync(path.join(dir, '.cg-secscan', 'baseline.json'), JSON.stringify({ version: 1, updatedAt: 'x', findings: { abc: { tool: 'semgrep', ruleId: 'semgrep/x' } } }));
  ADAPTERS.push({ name: 'fake', category: 'sast', applies: () => true, available: () => ({ ok: true, bin: 'f' }), version: () => '1', scan: () => ({ findings: [] }) });
  try { assert.deepEqual((await runScan(dir, { mode: 'ci', only: ['fake'] })).resolved, []); }
  finally { ADAPTERS.pop(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('hidden findings are counted at the top and listed in full', async () => {
  const many = Array.from({ length: 70 }, (_, i) => finding({ snippet: `s${i}`, line: i + 1 }));
  const r = await scanWith({ scan: () => ({ findings: [...many, finding({ file: 'vendor/v.js' }), finding({ file: 'b.js' })] }) },
    { config: { suppress: [{ rule: 'rule', path: 'a.js', reason: 'checked by hand' }] } });
  const head = toMarkdown(r).split('\n').slice(0, 10).join('\n');
  assert.match(head, /1 to review · 0 known and still open · 70 hidden by suppressions · 1 in excluded paths/);
  assert.match(head, /70 × config: checked by hand/);
  assert.equal(toSuppressedList(r).match(/a\.js:/g).length, 70);
});
